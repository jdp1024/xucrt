/*
 * xucrt - retarget an executable's VCRUNTIME140.dll, VCRUNTIME140_1.dll,
 *         and api-ms-win-crt-*.dll imports to ucrtbase.dll in place.
 *
 * Usage: xucrt <full path of exe> [output path] [/ucrt <path to ucrtbase.dll>]
 *
 * Every import descriptor (normal and delay-load) whose DLL name is
 * VCRUNTIME140.dll, VCRUNTIME140_1.dll, or api-ms-win-crt-*.dll is renamed to
 * ucrtbase.dll, provided every function it imports is exported by ucrtbase.dll.
 * The IAT/INT layout is untouched, so no code or data has to move.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NEW_DLL_NAME "ucrtbase"

#define xucrt_malloc(x) realloc(NULL, (x))

typedef struct PeFile {
    BYTE *data;
    DWORD size;
    union {
        IMAGE_NT_HEADERS32 *nt32;   /* valid when !is64 */
        IMAGE_NT_HEADERS64 *nt64;   /* valid when is64  */
    };
    BOOL is64;
    WORD machine;
    IMAGE_SECTION_HEADER *sections;
    WORD numSections;
    DWORD sizeOfHeaders;
} PeFile;

typedef struct ExportTable {
    PeFile pe;
    DWORD numNames;
    DWORD *nameRvas;
} ExportTable;

static BYTE *ReadWholeFile(const char *path, DWORD *outSize)
{
    FILE *f;
    long sz;
    BYTE *buf;
    size_t got;

    f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "error: cannot open '%s'\n", path);
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = (BYTE *)xucrt_malloc((size_t)sz);
    got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) {
        fprintf(stderr, "error: cannot read '%s'\n", path);
        free(buf);
        return NULL;
    }
    *outSize = (DWORD)got;
    return buf;
}

static BOOL WriteWholeFile(const char *path, const BYTE *data, DWORD size)
{
    FILE *f;
    size_t written;

    f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "error: cannot create '%s'\n", path);
        return FALSE;
    }
    written = fwrite(data, 1, size, f);
    fclose(f);
    if (written != size)
        fprintf(stderr, "error: cannot write '%s'\n", path);
    return written == size;
}

static BOOL ParsePe(PeFile *pe, BYTE *data, DWORD size, const char *path)
{
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)data;
    IMAGE_NT_HEADERS32 *nt;
    IMAGE_FILE_HEADER *fh;

    memset(pe, 0, sizeof(*pe));
    pe->data = data;
    pe->size = size;

    if (size < sizeof(IMAGE_DOS_HEADER) || dos->e_magic != IMAGE_DOS_SIGNATURE ||
        dos->e_lfanew <= 0 || (DWORD)dos->e_lfanew > size - sizeof(IMAGE_NT_HEADERS64)) {
        fprintf(stderr, "error: '%s' is not a valid PE file\n", path);
        return FALSE;
    }
    nt = (IMAGE_NT_HEADERS32 *)(data + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        fprintf(stderr, "error: '%s' has no PE signature\n", path);
        return FALSE;
    }
    fh = &nt->FileHeader;
    pe->machine = fh->Machine;
    if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        pe->is64 = TRUE;
        pe->nt64 = (IMAGE_NT_HEADERS64 *)nt;
        pe->sizeOfHeaders = pe->nt64->OptionalHeader.SizeOfHeaders;
    } else if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        pe->nt32 = nt;
        pe->sizeOfHeaders = nt->OptionalHeader.SizeOfHeaders;
    } else {
        fprintf(stderr, "error: '%s' has an unknown optional header magic\n", path);
        return FALSE;
    }
    pe->sections = (IMAGE_SECTION_HEADER *)((BYTE *)&nt->OptionalHeader + fh->SizeOfOptionalHeader);
    pe->numSections = fh->NumberOfSections;
    if ((BYTE *)(pe->sections + pe->numSections) > data + size) {
        fprintf(stderr, "error: '%s' has a truncated section table\n", path);
        return FALSE;
    }
    return TRUE;
}

static IMAGE_DATA_DIRECTORY *DataDir(PeFile *pe, int index)
{
    if (pe->is64) {
        if ((DWORD)index >= pe->nt64->OptionalHeader.NumberOfRvaAndSizes)
            return NULL;
        return &pe->nt64->OptionalHeader.DataDirectory[index];
    }
    if ((DWORD)index >= pe->nt32->OptionalHeader.NumberOfRvaAndSizes)
        return NULL;
    return &pe->nt32->OptionalHeader.DataDirectory[index];
}

/* Returns a pointer into the file buffer for an RVA, or NULL if it is not backed by file data. */
static void *RvaToPtr(PeFile *pe, DWORD rva, DWORD len)
{
    WORD i;

    if (rva < pe->sizeOfHeaders)
        return (rva + len <= pe->size) ? pe->data + rva : NULL;
    for (i = 0; i < pe->numSections; i++) {
        IMAGE_SECTION_HEADER *s = &pe->sections[i];
        DWORD vsize = s->Misc.VirtualSize ? s->Misc.VirtualSize : s->SizeOfRawData;
        if (rva >= s->VirtualAddress && rva < s->VirtualAddress + vsize) {
            DWORD delta = rva - s->VirtualAddress;
            if (delta + len > s->SizeOfRawData || s->PointerToRawData + delta + len > pe->size)
                return NULL;
            return pe->data + s->PointerToRawData + delta;
        }
    }
    return NULL;
}

static const char *RvaToStr(PeFile *pe, DWORD rva)
{
    const char *s = (const char *)RvaToPtr(pe, rva, 1);
    const char *end = (const char *)pe->data + pe->size;
    const char *p;

    if (!s)
        return NULL;
    for (p = s; p < end; p++)
        if (*p == '\0')
            return s;
    return NULL;
}

static BOOL LoadExports(ExportTable *et, const char *path)
{
    DWORD size;
    BYTE *data = ReadWholeFile(path, &size);
    IMAGE_DATA_DIRECTORY *dd;
    IMAGE_EXPORT_DIRECTORY *ed;

    if (!data)
        return FALSE;
    if (!ParsePe(&et->pe, data, size, path))
        return FALSE;
    dd = DataDir(&et->pe, IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (!dd || !dd->VirtualAddress ||
        !(ed = (IMAGE_EXPORT_DIRECTORY *)RvaToPtr(&et->pe, dd->VirtualAddress, sizeof(*ed)))) {
        fprintf(stderr, "error: '%s' has no export directory\n", path);
        return FALSE;
    }
    et->numNames = ed->NumberOfNames;
    et->nameRvas = (DWORD *)RvaToPtr(&et->pe, ed->AddressOfNames, et->numNames * sizeof(DWORD));
    if (!et->nameRvas) {
        fprintf(stderr, "error: '%s' has a corrupt export name table\n", path);
        return FALSE;
    }
    return TRUE;
}

/* Export names are sorted (strcmp order); returns the name-table index (usable as hint) or -1. */
static int FindExport(ExportTable *et, const char *name)
{
    int lo = 0, hi = (int)et->numNames - 1;

    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        const char *n = RvaToStr(&et->pe, et->nameRvas[mid]);
        int c;
        if (!n)
            return -1;
        c = strcmp(name, n);
        if (c == 0)
            return mid;
        if (c < 0)
            hi = mid - 1;
        else
            lo = mid + 1;
    }
    return -1;
}

static BOOL IsTargetDll(const char *name)
{
    return _strnicmp(name, "vcruntime140", 12) == 0 ||
           _strnicmp(name, "api-ms-win-crt-", 15) == 0;
}

typedef enum { CHECK_ONLY, APPLY } Pass;

/*
 * Walks one thunk array (INT preferred, else IAT). In CHECK_ONLY mode it reports
 * imports missing from ucrtbase and returns the number missing. In APPLY mode it
 * rewrites the hints to ucrtbase's export indices.
 */
static int ProcessThunks(PeFile *pe, ExportTable *ucrt, DWORD thunkRva, const char *dll, Pass pass)
{
    int missing = 0;
    DWORD step = pe->is64 ? 8 : 4;

    for (;; thunkRva += step) {
        ULONGLONG v;
        BOOL byOrdinal;
        IMAGE_IMPORT_BY_NAME *ibn;
        const char *fn;
        int idx;
        void *p = RvaToPtr(pe, thunkRva, step);

        if (!p) {
            fprintf(stderr, "error: corrupt thunk array for %s\n", dll);
            return missing + 1;
        }
        if (pe->is64) {
            v = *(ULONGLONG *)p;
            byOrdinal = (v & IMAGE_ORDINAL_FLAG64) != 0;
        } else {
            v = *(DWORD *)p;
            byOrdinal = (v & IMAGE_ORDINAL_FLAG32) != 0;
        }
        if (v == 0)
            break;
        if (byOrdinal) {
            if (pass == CHECK_ONLY)
                fprintf(stderr, "  %s: import by ordinal #%u cannot be mapped to ucrtbase\n",
                        dll, (unsigned)(v & 0xFFFF));
            missing++;
            continue;
        }
        ibn = (IMAGE_IMPORT_BY_NAME *)RvaToPtr(pe, (DWORD)v, sizeof(WORD) + 1);
        fn = ibn ? RvaToStr(pe, (DWORD)v + sizeof(WORD)) : NULL;
        if (!fn) {
            fprintf(stderr, "error: corrupt hint/name entry for %s\n", dll);
            return missing + 1;
        }
        idx = FindExport(ucrt, fn);
        if (idx < 0) {
            if (pass == CHECK_ONLY)
                fprintf(stderr, "  %s!%s is not exported by " NEW_DLL_NAME "\n", dll, fn);
            missing++;
        } else if (pass == APPLY) {
            ibn->Hint = (WORD)(idx <= 0xFFFF ? idx : 0);
        }
    }
    return missing;
}

static BOOL RenameDll(PeFile *pe, DWORD nameRva, const char *oldName)
{
    size_t oldLen = strlen(oldName);
    char *p = (char *)RvaToPtr(pe, nameRva, (DWORD)oldLen + 1);

    if (!p || oldLen < strlen(NEW_DLL_NAME)) {
        fprintf(stderr, "error: no room to rename %s in place\n", oldName);
        return FALSE;
    }
    memset(p, 0, oldLen + 1);
    memcpy(p, NEW_DLL_NAME, strlen(NEW_DLL_NAME));
    return TRUE;
}

/* Restores an IAT entry set from the INT (used when unbinding). */
static BOOL CopyThunks(PeFile *pe, DWORD srcRva, DWORD dstRva)
{
    DWORD step = pe->is64 ? 8 : 4;

    for (;; srcRva += step, dstRva += step) {
        BYTE *s = (BYTE *)RvaToPtr(pe, srcRva, step);
        BYTE *d = (BYTE *)RvaToPtr(pe, dstRva, step);
        ULONGLONG v = 0;
        if (!s || !d)
            return FALSE;
        memcpy(&v, s, step);
        memcpy(d, s, step);
        if (v == 0)
            return TRUE;
    }
}

typedef struct Stats {
    int converted;
    int skipped;
} Stats;

static BOOL GetThunk(PeFile *pe, DWORD rva, ULONGLONG *v)
{
    DWORD step = pe->is64 ? 8 : 4;
    void *p = RvaToPtr(pe, rva, step);

    if (!p)
        return FALSE;
    *v = 0;
    memcpy(v, p, step);
    return TRUE;
}

static BOOL SetThunk(PeFile *pe, DWORD rva, ULONGLONG v)
{
    DWORD step = pe->is64 ? 8 : 4;
    void *p = RvaToPtr(pe, rva, step);

    if (!p)
        return FALSE;
    memcpy(p, &v, step);
    return TRUE;
}

static BOOL IsNewDllName(PeFile *pe, DWORD rva)
{
    const char *s = rva ? RvaToStr(pe, rva) : NULL;
    return s && _stricmp(s, NEW_DLL_NAME) == 0;
}

static void AddUnique(DWORD *list, DWORD *count, DWORD cap, DWORD v)
{
    DWORD i;

    for (i = 0; i < *count; i++)
        if (list[i] == v)
            return;
    if (*count < cap)
        list[(*count)++] = v;
}

/*
 * Blanks unreferenced "ucrtbase.dll" strings left by earlier runs whose
 * descriptors were already merged away. Only the window spanned by the import
 * hint/name entries and DLL names is searched, which the linker emits as one
 * contiguous block, so unrelated string literals are not touched.
 */
static int SweepOrphanNames(PeFile *pe, DWORD canonical)
{
    IMAGE_DATA_DIRECTORY *dd = DataDir(pe, IMAGE_DIRECTORY_ENTRY_IMPORT);
    DWORD step = pe->is64 ? 8 : 4;
    DWORD lo = 0xFFFFFFFF, hi = 0, rva, r;
    size_t len = strlen(NEW_DLL_NAME);
    int blanked = 0;

    if (!dd || !dd->VirtualAddress)
        return 0;
    for (rva = dd->VirtualAddress;; rva += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)RvaToPtr(pe, rva, sizeof(*d));
        DWORD t;
        ULONGLONG v;
        const char *s;

        if (!d || (d->Name == 0 && d->FirstThunk == 0))
            break;
        if ((s = RvaToStr(pe, d->Name)) != NULL) {
            if (d->Name < lo) lo = d->Name;
            if (d->Name + (DWORD)strlen(s) + 1 > hi) hi = d->Name + (DWORD)strlen(s) + 1;
        }
        if (!d->OriginalFirstThunk && d->TimeDateStamp != 0)
            continue; /* bound IAT holds addresses, not hint/name RVAs */
        t = d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk;
        for (; GetThunk(pe, t, &v) && v != 0; t += step) {
            BOOL byOrd = pe->is64 ? (v & IMAGE_ORDINAL_FLAG64) != 0 : (v & IMAGE_ORDINAL_FLAG32) != 0;
            if (byOrd || !(s = RvaToStr(pe, (DWORD)v + 2)))
                continue;
            if ((DWORD)v < lo) lo = (DWORD)v;
            if ((DWORD)v + 2 + (DWORD)strlen(s) + 1 > hi) hi = (DWORD)v + 2 + (DWORD)strlen(s) + 1;
        }
    }
    if (lo >= hi)
        return 0;
    /* The last block's DLL name follows its final hint/name entry. */
    hi += (DWORD)len + 16;

    for (r = lo; r + len < hi; r++) {
        char *p = (char *)RvaToPtr(pe, r, (DWORD)len + 1);
        char *prev = (char *)RvaToPtr(pe, r - 1, 1);
        if (r == canonical || !p || !prev || *prev != '\0' || p[len] != '\0' ||
            _strnicmp(p, NEW_DLL_NAME, len) != 0)
            continue;
        memset(p, 0, len);
        blanked++;
        r += (DWORD)len;
    }
    return blanked;
}

/*
 * Points every ucrtbase.dll import/delay-import descriptor at a single name
 * string and blanks the now-unreferenced duplicate strings.
 */
static int DedupeNames(PeFile *pe)
{
    IMAGE_DATA_DIRECTORY *idd = DataDir(pe, IMAGE_DIRECTORY_ENTRY_IMPORT);
    IMAGE_DATA_DIRECTORY *ddd = DataDir(pe, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT);
    DWORD names[512];
    DWORD count = 0, canonical = 0, rva, i;
    int blanked = 0;

    if (idd && idd->VirtualAddress) {
        for (rva = idd->VirtualAddress;; rva += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)RvaToPtr(pe, rva, sizeof(*d));
            if (!d || (d->Name == 0 && d->FirstThunk == 0))
                break;
            if (!IsNewDllName(pe, d->Name))
                continue;
            if (!canonical)
                canonical = d->Name;
            AddUnique(names, &count, _countof(names), d->Name);
            d->Name = canonical;
        }
    }
    /* VA-based (legacy) delay descriptors are left alone. */
    if (ddd && ddd->VirtualAddress) {
        for (rva = ddd->VirtualAddress;; rva += sizeof(IMAGE_DELAYLOAD_DESCRIPTOR)) {
            IMAGE_DELAYLOAD_DESCRIPTOR *d = (IMAGE_DELAYLOAD_DESCRIPTOR *)RvaToPtr(pe, rva, sizeof(*d));
            if (!d || d->DllNameRVA == 0)
                break;
            if (!d->Attributes.RvaBased || !IsNewDllName(pe, d->DllNameRVA))
                continue;
            if (!canonical)
                canonical = d->DllNameRVA;
            AddUnique(names, &count, _countof(names), d->DllNameRVA);
            d->DllNameRVA = canonical;
        }
    }

    for (i = 0; i < count; i++) {
        char *s;
        if (names[i] == canonical)
            continue;
        s = (char *)RvaToPtr(pe, names[i], (DWORD)strlen(NEW_DLL_NAME) + 1);
        if (s) {
            memset(s, 0, strlen(s));
            blanked++;
        }
    }
    if (canonical)
        blanked += SweepOrphanNames(pe, canonical);
    if (blanked)
        printf("Shared one \"" NEW_DLL_NAME "\" name string; removed %d duplicates.\n", blanked);
    return blanked;
}

typedef struct MergeItem {
    DWORD index;   /* position in the import descriptor array */
    DWORD count;   /* number of thunks, excluding the terminator */
    IMAGE_IMPORT_DESCRIPTOR desc;
} MergeItem;

static int __cdecl CompareByIat(const void *a, const void *b)
{
    DWORD x = ((const MergeItem *)a)->desc.FirstThunk, y = ((const MergeItem *)b)->desc.FirstThunk;
    return x < y ? -1 : x > y;
}

/*
 * Folds multiple ucrtbase.dll descriptors into one. IAT slots cannot move (code
 * references them by address), so only descriptors whose IAT blocks are adjacent
 * (each separated just by its own null terminator) are merged. The separator slots
 * become duplicate imports so the merged thunk array has no interior nulls.
 */
static BOOL MergeImports(PeFile *pe, int *removedCount)
{
    IMAGE_DATA_DIRECTORY *dd = DataDir(pe, IMAGE_DIRECTORY_ENTRY_IMPORT);
    DWORD step = pe->is64 ? 8 : 4;
    IMAGE_IMPORT_DESCRIPTOR *table, *descs = NULL;
    MergeItem *items = NULL;
    BOOL *removed = NULL;
    DWORD n = 0, m = 0, i, j, out;
    int groups = 0, merged = 0;
    BOOL ok = FALSE;

    *removedCount = 0;
    if (!dd || !dd->VirtualAddress)
        return TRUE;
    for (;; n++) {
        IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)RvaToPtr(
            pe, dd->VirtualAddress + n * (DWORD)sizeof(*d), sizeof(*d));
        if (!d) {
            fprintf(stderr, "error: corrupt import directory\n");
            return FALSE;
        }
        if (d->Name == 0 && d->FirstThunk == 0)
            break;
    }
    table = (IMAGE_IMPORT_DESCRIPTOR *)RvaToPtr(pe, dd->VirtualAddress, (n + 1) * (DWORD)sizeof(*table));
    descs = (IMAGE_IMPORT_DESCRIPTOR *)xucrt_malloc((n + 1) * sizeof(*descs));
    items = (MergeItem *)xucrt_malloc((n + 1) * sizeof(*items));
    removed = (BOOL *)calloc(n + 1, sizeof(*removed));
    if (!table || !descs)
        goto done;
    memcpy(descs, table, n * sizeof(*descs));

    for (i = 0; i < n; i++) {
        const char *name = RvaToStr(pe, descs[i].Name);
        DWORD lookup = descs[i].OriginalFirstThunk ? descs[i].OriginalFirstThunk : descs[i].FirstThunk;
        ULONGLONG v;
        DWORD c = 0;

        if (!name || _stricmp(name, NEW_DLL_NAME) != 0 || descs[i].TimeDateStamp != 0)
            continue;
        while (GetThunk(pe, lookup + c * step, &v) && v != 0)
            c++;
        items[m].index = i;
        items[m].count = c;
        items[m].desc = descs[i];
        m++;
    }
    if (m < 2) {
        ok = TRUE;
        goto done;
    }
    qsort(items, m, sizeof(*items), CompareByIat);

    for (i = 0; i < m; i = j) {
        MergeItem *first = &items[i];
        ULONGLONG filler = 0;
        BOOL sameIntLayout = first->desc.OriginalFirstThunk != 0;
        DWORD k, keep;

        /* Extend the run while the next IAT block starts right after this one's terminator. */
        for (j = i + 1; j < m; j++) {
            MergeItem *prev = &items[j - 1];
            if (items[j].desc.FirstThunk != prev->desc.FirstThunk + (prev->count + 1) * step)
                break;
        }
        groups++;
        if (j - i < 2)
            continue;

        for (k = i; k < j; k++) {
            DWORD lookup = items[k].desc.OriginalFirstThunk ? items[k].desc.OriginalFirstThunk
                                                            : items[k].desc.FirstThunk;
            if (!filler && items[k].count)
                GetThunk(pe, lookup, &filler);
            if (!items[k].desc.OriginalFirstThunk ||
                items[k].desc.OriginalFirstThunk - items[k].desc.FirstThunk !=
                    first->desc.OriginalFirstThunk - first->desc.FirstThunk)
                sameIntLayout = FALSE;
        }
        if (!filler)
            continue;

        for (k = i; k < j; k++) {
            MergeItem *it = &items[k];
            if (!sameIntLayout && it->desc.OriginalFirstThunk)
                CopyThunks(pe, it->desc.OriginalFirstThunk, it->desc.FirstThunk);
            if (k + 1 < j) {
                DWORD sep = it->count * step;
                if (!SetThunk(pe, it->desc.FirstThunk + sep, filler) ||
                    (sameIntLayout && !SetThunk(pe, it->desc.OriginalFirstThunk + sep, filler))) {
                    fprintf(stderr, "error: cannot write merged thunk\n");
                    goto done;
                }
            }
        }

        /* Keep the descriptor that appears first in the table; drop the rest. */
        keep = first->index;
        for (k = i; k < j; k++)
            if (items[k].index < keep)
                keep = items[k].index;
        for (k = i; k < j; k++)
            if (items[k].index != keep)
                removed[items[k].index] = TRUE;
        descs[keep].FirstThunk = first->desc.FirstThunk;
        /* Without a matching INT layout the IAT doubles as the lookup table. */
        descs[keep].OriginalFirstThunk = sameIntLayout ? first->desc.OriginalFirstThunk : 0;
        descs[keep].TimeDateStamp = 0;
        descs[keep].ForwarderChain = 0;
        merged += (int)(j - i);
    }

    for (i = 0, out = 0; i < n; i++)
        if (!removed[i])
            table[out++] = descs[i];
    memset(&table[out], 0, (n + 1 - out) * sizeof(*table));
    dd->Size = (out + 1) * (DWORD)sizeof(*table);
    *removedCount = (int)(n - out);

    if (merged)
        printf("Merged %d " NEW_DLL_NAME " descriptors into %d.\n", merged, merged - (int)(n - out));
    if (groups > 1) {
        printf("note: " NEW_DLL_NAME " still has %d descriptors because their IAT blocks are not adjacent.\n",
               groups);
        /* Name the foreign IAT blocks that sit between ucrtbase runs. */
        for (i = 1; i < m; i++) {
            DWORD gapStart = items[i - 1].desc.FirstThunk + (items[i - 1].count + 1) * step;
            DWORD gapEnd = items[i].desc.FirstThunk;
            if (gapStart >= gapEnd)
                continue;
            for (j = 0; j < n; j++) {
                const char *nm;
                if (descs[j].FirstThunk < gapStart || descs[j].FirstThunk >= gapEnd)
                    continue;
                nm = RvaToStr(pe, descs[j].Name);
                printf("      %s's IAT lies between them\n", nm ? nm : "?");
            }
        }
    }
    ok = TRUE;

done:
    if (!ok && (!table || !descs))
        fprintf(stderr, "error: out of memory or corrupt import directory\n");
    free(descs);
    free(items);
    free(removed);
    return ok;
}

static BOOL PatchImports(PeFile *pe, ExportTable *ucrt, Stats *st)
{
    IMAGE_DATA_DIRECTORY *dd = DataDir(pe, IMAGE_DIRECTORY_ENTRY_IMPORT);
    IMAGE_IMPORT_DESCRIPTOR *d;
    BOOL anyUnbound = FALSE;

    if (!dd || !dd->VirtualAddress)
        return TRUE;
    {
        DWORD rva = dd->VirtualAddress;
        for (;; rva += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            const char *name;
            char nameCopy[256];
            DWORD lookupRva;

            d = (IMAGE_IMPORT_DESCRIPTOR *)RvaToPtr(pe, rva, sizeof(*d));
            if (!d) {
                fprintf(stderr, "error: corrupt import directory\n");
                return FALSE;
            }
            if (d->Name == 0 && d->FirstThunk == 0)
                break;
            name = RvaToStr(pe, d->Name);
            if (!name) {
                fprintf(stderr, "error: corrupt import descriptor name\n");
                return FALSE;
            }
            if (!IsTargetDll(name))
                continue;
            strncpy_s(nameCopy, sizeof(nameCopy), name, _TRUNCATE);

            /* A bound IAT holds addresses, so names must come from the INT. */
            lookupRva = d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk;
            if (!d->OriginalFirstThunk && d->TimeDateStamp != 0) {
                fprintf(stderr, "  %s: bound import without INT, skipped\n", nameCopy);
                st->skipped++;
                continue;
            }
            if (ProcessThunks(pe, ucrt, lookupRva, nameCopy, CHECK_ONLY) != 0) {
                fprintf(stderr, "  %s: left unchanged\n", nameCopy);
                st->skipped++;
                continue;
            }
            ProcessThunks(pe, ucrt, lookupRva, nameCopy, APPLY);
            if (!RenameDll(pe, d->Name, nameCopy))
                return FALSE;
            if (d->TimeDateStamp != 0) {
                CopyThunks(pe, d->OriginalFirstThunk, d->FirstThunk);
                d->TimeDateStamp = 0;
                d->ForwarderChain = 0;
                anyUnbound = TRUE;
            }
            printf("  %-40s -> " NEW_DLL_NAME "\n", nameCopy);
            st->converted++;
        }
    }

    /* Binding info for a renamed DLL is no longer valid; drop the bound import directory. */
    if (anyUnbound) {
        IMAGE_DATA_DIRECTORY *bd = DataDir(pe, IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT);
        if (bd && bd->VirtualAddress) {
            bd->VirtualAddress = 0;
            bd->Size = 0;
        }
    }
    return TRUE;
}

static BOOL PatchDelayImports(PeFile *pe, ExportTable *ucrt, Stats *st)
{
    IMAGE_DATA_DIRECTORY *dd = DataDir(pe, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT);
    DWORD rva;
    ULONGLONG imageBase = pe->is64 ? pe->nt64->OptionalHeader.ImageBase : pe->nt32->OptionalHeader.ImageBase;

    if (!dd || !dd->VirtualAddress)
        return TRUE;
    for (rva = dd->VirtualAddress;; rva += sizeof(IMAGE_DELAYLOAD_DESCRIPTOR)) {
        IMAGE_DELAYLOAD_DESCRIPTOR *d = (IMAGE_DELAYLOAD_DESCRIPTOR *)RvaToPtr(pe, rva, sizeof(*d));
        BOOL rvaBased;
        DWORD nameRva, intRva;
        const char *name;
        char nameCopy[256];

        if (!d) {
            fprintf(stderr, "error: corrupt delay import directory\n");
            return FALSE;
        }
        if (d->DllNameRVA == 0)
            break;
        /* Old VC6-style descriptors store VAs instead of RVAs. */
        rvaBased = d->Attributes.RvaBased;
        nameRva = rvaBased ? d->DllNameRVA : (DWORD)(d->DllNameRVA - imageBase);
        intRva = rvaBased ? d->ImportNameTableRVA : (DWORD)(d->ImportNameTableRVA - imageBase);
        name = RvaToStr(pe, nameRva);
        if (!name) {
            fprintf(stderr, "error: corrupt delay import name\n");
            return FALSE;
        }
        if (!IsTargetDll(name))
            continue;
        strncpy_s(nameCopy, sizeof(nameCopy), name, _TRUNCATE);
        if (!rvaBased) {
            fprintf(stderr, "  %s (delay): VA-based descriptor not supported, skipped\n", nameCopy);
            st->skipped++;
            continue;
        }
        if (ProcessThunks(pe, ucrt, intRva, nameCopy, CHECK_ONLY) != 0) {
            fprintf(stderr, "  %s (delay): left unchanged\n", nameCopy);
            st->skipped++;
            continue;
        }
        ProcessThunks(pe, ucrt, intRva, nameCopy, APPLY);
        if (!RenameDll(pe, nameRva, nameCopy))
            return FALSE;
        if (d->TimeDateStamp != 0)
            d->TimeDateStamp = 0; /* invalidates any bound delay IAT */
        printf("  %-40s -> " NEW_DLL_NAME " (delay-load)\n", nameCopy);
        st->converted++;
    }
    return TRUE;
}

static BOOL HasDllExtension(const char *name)
{
    size_t len = strlen(name);

    return len >= 4 && _stricmp(name + len - 4, ".dll") == 0;
}

static BOOL StripDllExtension(char *name)
{
    size_t len;

    if (!HasDllExtension(name))
        return FALSE;
    len = strlen(name);
    memset(name + len - 4, 0, 5);
    return TRUE;
}

static BOOL StripImportDllExtensions(PeFile *pe, int *stripped)
{
    IMAGE_DATA_DIRECTORY *dd = DataDir(pe, IMAGE_DIRECTORY_ENTRY_IMPORT);
    IMAGE_DATA_DIRECTORY *delay = DataDir(pe, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT);
    BOOL anyUnbound = FALSE;
    DWORD rva;

    *stripped = 0;
    if (dd && dd->VirtualAddress) {
        for (rva = dd->VirtualAddress;; rva += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)RvaToPtr(pe, rva, sizeof(*d));
            char *name;

            if (!d) {
                fprintf(stderr, "error: corrupt import directory\n");
                return FALSE;
            }
            if (d->Name == 0 && d->FirstThunk == 0)
                break;
            name = (char *)RvaToStr(pe, d->Name);
            if (!name) {
                fprintf(stderr, "error: corrupt import descriptor name\n");
                return FALSE;
            }
            if (!HasDllExtension(name))
                continue;
            if (d->TimeDateStamp != 0) {
                if (!d->OriginalFirstThunk) {
                    fprintf(stderr, "error: %s: bound import without INT; cannot remove .dll extension\n",
                            name);
                    return FALSE;
                }
                if (!CopyThunks(pe, d->OriginalFirstThunk, d->FirstThunk)) {
                    fprintf(stderr, "error: corrupt bound IAT for %s\n", name);
                    return FALSE;
                }
                d->TimeDateStamp = 0;
                d->ForwarderChain = 0;
                anyUnbound = TRUE;
            }
            if (*stripped == 0)
                printf("DLL names before and after removing .dll:\n");
            printf("  %-40s -> ", name);
            StripDllExtension(name);
            printf("%s\n", name);
            (*stripped)++;
        }
    }

    if (delay && delay->VirtualAddress) {
        for (rva = delay->VirtualAddress;; rva += sizeof(IMAGE_DELAYLOAD_DESCRIPTOR)) {
            IMAGE_DELAYLOAD_DESCRIPTOR *d = (IMAGE_DELAYLOAD_DESCRIPTOR *)RvaToPtr(pe, rva, sizeof(*d));
            DWORD nameRva;
            ULONGLONG imageBase;
            char *name;

            if (!d) {
                fprintf(stderr, "error: corrupt delay import directory\n");
                return FALSE;
            }
            if (d->DllNameRVA == 0)
                break;
            imageBase = pe->is64 ? pe->nt64->OptionalHeader.ImageBase : pe->nt32->OptionalHeader.ImageBase;
            nameRva = d->Attributes.RvaBased ? d->DllNameRVA : (DWORD)(d->DllNameRVA - imageBase);
            name = (char *)RvaToStr(pe, nameRva);
            if (!name) {
                fprintf(stderr, "error: corrupt delay import name\n");
                return FALSE;
            }
            if (HasDllExtension(name)) {
                if (*stripped == 0)
                    printf("DLL names before and after removing .dll:\n");
                printf("  %s -> ", name);
                StripDllExtension(name);
                printf("%s\n", name);
                if (d->TimeDateStamp != 0)
                    d->TimeDateStamp = 0;
                (*stripped)++;
            }
        }
    }

    if (anyUnbound) {
        IMAGE_DATA_DIRECTORY *bound = DataDir(pe, IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT);
        if (bound && bound->VirtualAddress) {
            bound->VirtualAddress = 0;
            bound->Size = 0;
        }
    }
    if (*stripped)
        printf("Removed .dll extensions from %d import names.\n", *stripped);
    return TRUE;
}

typedef struct Reloc {
    DWORD oldRva;
    DWORD newRva;
    DWORD len;
} Reloc;

static int __cdecl CompareReloc(const void *a, const void *b)
{
    DWORD x = ((const Reloc *)a)->oldRva, y = ((const Reloc *)b)->oldRva;
    return x < y ? -1 : x > y;
}

static Reloc *FindReloc(Reloc *list, DWORD count, DWORD oldRva)
{
    Reloc key;
    key.oldRva = oldRva;
    return (Reloc *)bsearch(&key, list, count, sizeof(*list), CompareReloc);
}

static BOOL AddReloc(Reloc **list, DWORD *count, DWORD *cap, DWORD rva, DWORD len)
{
    if (*count == *cap) {
        DWORD nc = *cap ? *cap * 2 : 256;
        Reloc *nl = (Reloc *)realloc(*list, nc * sizeof(**list));
        if (!nl)
            return FALSE;
        *list = nl;
        *cap = nc;
    }
    (*list)[*count].oldRva = rva;
    (*list)[*count].newRva = 0;
    (*list)[*count].len = len;
    (*count)++;
    return TRUE;
}

/* Sorts and removes duplicate entries (same old RVA). */
static void UniqueRelocs(Reloc *list, DWORD *count)
{
    DWORD i, o = 0;

    qsort(list, *count, sizeof(*list), CompareReloc);
    for (i = 0; i < *count; i++)
        if (o == 0 || list[o - 1].oldRva != list[i].oldRva)
            list[o++] = list[i];
    *count = o;
}

static BOOL RangesOverlap(DWORD a, DWORD aEnd, DWORD b, DWORD bEnd)
{
    return a < bEnd && b < aEnd;
}

static DWORD AlignUp(DWORD v, DWORD a)
{
    return a ? (v + a - 1) / a * a : v;
}

/*
 * After the import area shrank to newEnd, cut the section's raw data down to
 * the file alignment and pull all later file data back by the freed amount.
 */
static DWORD TrimSection(PeFile *pe, DWORD newEnd)
{
    DWORD fileAlign = pe->is64 ? pe->nt64->OptionalHeader.FileAlignment : pe->nt32->OptionalHeader.FileAlignment;
    DWORD sectAlign = pe->is64 ? pe->nt64->OptionalHeader.SectionAlignment : pe->nt32->OptionalHeader.SectionAlignment;
    IMAGE_SECTION_HEADER *s = NULL;
    DWORD i, vsize, newV, newRaw, delta, rawEnd, imageEnd = 0;
    IMAGE_DATA_DIRECTORY *dbg, *sec;
    IMAGE_FILE_HEADER *fh = pe->is64 ? &pe->nt64->FileHeader : &pe->nt32->FileHeader;

    for (i = 0; i < pe->numSections; i++) {
        IMAGE_SECTION_HEADER *c = &pe->sections[i];
        DWORD vs = c->Misc.VirtualSize ? c->Misc.VirtualSize : c->SizeOfRawData;
        if (newEnd > c->VirtualAddress && newEnd <= c->VirtualAddress + vs)
            s = c;
    }
    if (!s || !s->SizeOfRawData)
        return 0;
    vsize = s->Misc.VirtualSize ? s->Misc.VirtualSize : s->SizeOfRawData;
    rawEnd = s->PointerToRawData + s->SizeOfRawData;
    if (rawEnd > pe->size)
        return 0;
    /* Everything after the import area in this section must be zero padding. */
    for (i = newEnd - s->VirtualAddress; i < s->SizeOfRawData; i++)
        if (pe->data[s->PointerToRawData + i] != 0)
            return 0;
    /* No data directory may point past the new end inside this section. */
    for (i = 0; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; i++) {
        IMAGE_DATA_DIRECTORY *d = DataDir(pe, (int)i);
        if (!d || !d->VirtualAddress || i == IMAGE_DIRECTORY_ENTRY_SECURITY)
            continue;
        if (RangesOverlap(d->VirtualAddress, d->VirtualAddress + (d->Size ? d->Size : 1), newEnd,
                          s->VirtualAddress + max(vsize, s->SizeOfRawData)))
            return 0;
    }

    newV = newEnd - s->VirtualAddress;
    newRaw = AlignUp(newV, fileAlign);
    if (newRaw >= s->SizeOfRawData)
        return 0;
    delta = s->SizeOfRawData - newRaw;

    /* Fix file offsets that live after the removed bytes (read through the old mapping first). */
    dbg = DataDir(pe, IMAGE_DIRECTORY_ENTRY_DEBUG);
    if (dbg && dbg->VirtualAddress) {
        DWORD cnt = dbg->Size / sizeof(IMAGE_DEBUG_DIRECTORY);
        IMAGE_DEBUG_DIRECTORY *e = (IMAGE_DEBUG_DIRECTORY *)RvaToPtr(pe, dbg->VirtualAddress, cnt * sizeof(*e));
        for (i = 0; e && i < cnt; i++)
            if (e[i].PointerToRawData >= rawEnd)
                e[i].PointerToRawData -= delta;
    }
    sec = DataDir(pe, IMAGE_DIRECTORY_ENTRY_SECURITY);
    if (sec && sec->VirtualAddress >= rawEnd)
        sec->VirtualAddress -= delta;
    if (fh->PointerToSymbolTable >= rawEnd)
        fh->PointerToSymbolTable -= delta;
    for (i = 0; i < pe->numSections; i++)
        if (&pe->sections[i] != s && pe->sections[i].PointerToRawData >= rawEnd)
            pe->sections[i].PointerToRawData -= delta;

    memmove(pe->data + rawEnd - delta, pe->data + rawEnd, pe->size - rawEnd);
    pe->size -= delta;
    s->SizeOfRawData = newRaw;
    s->Misc.VirtualSize = newV;
    if (s->Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) {
        DWORD *sid = pe->is64 ? &pe->nt64->OptionalHeader.SizeOfInitializedData
                              : &pe->nt32->OptionalHeader.SizeOfInitializedData;
        *sid = *sid >= delta ? *sid - delta : 0;
    }
    for (i = 0; i < pe->numSections; i++) {
        IMAGE_SECTION_HEADER *c = &pe->sections[i];
        DWORD end = c->VirtualAddress + (c->Misc.VirtualSize ? c->Misc.VirtualSize : c->SizeOfRawData);
        if (end > imageEnd)
            imageEnd = end;
    }
    if (pe->is64)
        pe->nt64->OptionalHeader.SizeOfImage = AlignUp(imageEnd, sectAlign);
    else
        pe->nt32->OptionalHeader.SizeOfImage = AlignUp(imageEnd, sectAlign);
    return delta;
}

/*
 * Repacks the import descriptors, import name tables, hint/name entries and DLL
 * names so the holes left by merging collapse into one block at the end, then
 * trims that block from the file where alignment allows. The IAT never moves.
 * Returns the number of bytes freed in the import area, or 0 if nothing was done.
 */
static DWORD CompactImports(PeFile *pe)
{
    IMAGE_DATA_DIRECTORY *dd = DataDir(pe, IMAGE_DIRECTORY_ENTRY_IMPORT);
    DWORD step = pe->is64 ? 8 : 4;
    Reloc *hn = NULL, *nm = NULL, *ints = NULL;
    DWORD hnCount = 0, hnCap = 0, nmCount = 0, nmCap = 0, intCount = 0, intCap = 0;
    DWORD n = 0, lo, hi, descEnd, i, pos, freed = 0, trimmed;
    IMAGE_IMPORT_DESCRIPTOR *descs;
    BYTE *owned = NULL, *region, *buf = NULL;
    const char *why = NULL;

    if (!dd || !dd->VirtualAddress)
        return 0;
    lo = dd->VirtualAddress;
    while (RvaToPtr(pe, lo + n * (DWORD)sizeof(IMAGE_IMPORT_DESCRIPTOR), sizeof(IMAGE_IMPORT_DESCRIPTOR))) {
        IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)RvaToPtr(
            pe, lo + n * (DWORD)sizeof(*d), sizeof(*d));
        if (d->Name == 0 && d->FirstThunk == 0)
            break;
        n++;
    }
    descEnd = lo + (n + 1) * (DWORD)sizeof(IMAGE_IMPORT_DESCRIPTOR);
    descs = (IMAGE_IMPORT_DESCRIPTOR *)RvaToPtr(pe, lo, descEnd - lo);
    if (!descs)
        return 0;
    hi = descEnd;

    /* Collect everything the descriptors own. */
    for (i = 0; i < n; i++) {
        IMAGE_IMPORT_DESCRIPTOR *d = &descs[i];
        const char *s = RvaToStr(pe, d->Name);
        DWORD c = 0, pass;
        ULONGLONG v;

        if (!s || !AddReloc(&nm, &nmCount, &nmCap, d->Name, (DWORD)strlen(s) + 1)) {
            why = "bad DLL name";
            goto done;
        }
        if (d->OriginalFirstThunk) {
            while (GetThunk(pe, d->OriginalFirstThunk + c * step, &v) && v != 0)
                c++;
            if (!AddReloc(&ints, &intCount, &intCap, d->OriginalFirstThunk, (c + 1) * step)) {
                why = "out of memory";
                goto done;
            }
        }
        /* Hint/name entries are referenced by the INT and, when unbound, by the IAT. */
        for (pass = 0; pass < 2; pass++) {
            DWORD t = pass == 0 ? d->OriginalFirstThunk : d->FirstThunk;
            if (!t || (pass == 1 && d->TimeDateStamp != 0))
                continue;
            for (; GetThunk(pe, t, &v) && v != 0; t += step) {
                BOOL byOrd = pe->is64 ? (v & IMAGE_ORDINAL_FLAG64) != 0 : (v & IMAGE_ORDINAL_FLAG32) != 0;
                if (byOrd)
                    continue;
                s = RvaToStr(pe, (DWORD)v + 2);
                if (!s || !AddReloc(&hn, &hnCount, &hnCap, (DWORD)v, 2 + (DWORD)strlen(s) + 1)) {
                    why = "bad hint/name entry";
                    goto done;
                }
            }
        }
    }
    UniqueRelocs(hn, &hnCount);
    UniqueRelocs(nm, &nmCount);

    for (i = 0; i < intCount; i++) {
        if (ints[i].oldRva < descEnd) { why = "INT precedes descriptors"; goto done; }
        hi = max(hi, ints[i].oldRva + ints[i].len);
    }
    for (i = 0; i < hnCount; i++) {
        if (hn[i].oldRva < descEnd) { why = "hint/name precedes descriptors"; goto done; }
        hi = max(hi, hn[i].oldRva + hn[i].len);
    }
    for (i = 0; i < nmCount; i++) {
        if (nm[i].oldRva < descEnd) { why = "DLL name precedes descriptors"; goto done; }
        hi = max(hi, nm[i].oldRva + nm[i].len);
    }
    region = (BYTE *)RvaToPtr(pe, lo, hi - lo);
    if (!region) { why = "import area not file-backed"; goto done; }

    /* Every byte in [lo, hi) must be owned import data or zero padding. */
    owned = (BYTE *)calloc(hi - lo, 1);
    if (!owned) { why = "out of memory"; goto done; }
    memset(owned, 1, descEnd - lo);
    for (i = 0; i < intCount; i++) memset(owned + ints[i].oldRva - lo, 1, ints[i].len);
    for (i = 0; i < hnCount; i++) memset(owned + hn[i].oldRva - lo, 1, hn[i].len);
    for (i = 0; i < nmCount; i++) memset(owned + nm[i].oldRva - lo, 1, nm[i].len);
    for (i = 0; i < hi - lo; i++)
        if (!owned[i] && region[i]) { why = "unrecognised data inside the import area"; goto done; }

    /* Nothing else may point into the area. */
    for (i = 0; i < n; i++) {
        DWORD c = 0;
        ULONGLONG v;
        while (GetThunk(pe, descs[i].FirstThunk + c * step, &v) && v != 0)
            c++;
        if (RangesOverlap(descs[i].FirstThunk, descs[i].FirstThunk + (c + 1) * step, lo, hi)) {
            why = "an IAT lies inside the import area";
            goto done;
        }
    }
    for (i = 0; i < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; i++) {
        IMAGE_DATA_DIRECTORY *d = DataDir(pe, (int)i);
        if (!d || !d->VirtualAddress || i == IMAGE_DIRECTORY_ENTRY_IMPORT || i == IMAGE_DIRECTORY_ENTRY_SECURITY)
            continue;
        if (RangesOverlap(d->VirtualAddress, d->VirtualAddress + (d->Size ? d->Size : 1), lo, hi)) {
            why = "another data directory points into the import area";
            goto done;
        }
    }
    {
        IMAGE_DATA_DIRECTORY *dl = DataDir(pe, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT);
        DWORD r;
        if (dl && dl->VirtualAddress) {
            for (r = dl->VirtualAddress;; r += sizeof(IMAGE_DELAYLOAD_DESCRIPTOR)) {
                IMAGE_DELAYLOAD_DESCRIPTOR *d = (IMAGE_DELAYLOAD_DESCRIPTOR *)RvaToPtr(pe, r, sizeof(*d));
                DWORD t;
                ULONGLONG v;
                if (!d || d->DllNameRVA == 0)
                    break;
                if (!d->Attributes.RvaBased) { why = "legacy delay-load descriptors present"; goto done; }
                if ((d->DllNameRVA >= lo && d->DllNameRVA < hi) ||
                    (d->ImportNameTableRVA >= lo && d->ImportNameTableRVA < hi)) {
                    why = "delay-load data shares the import area";
                    goto done;
                }
                for (t = d->ImportNameTableRVA; GetThunk(pe, t, &v) && v != 0; t += step)
                    if ((DWORD)v >= lo && (DWORD)v < hi) {
                        why = "delay-load data shares the import area";
                        goto done;
                    }
            }
        }
    }

    /* Lay out: descriptors, INTs, hint/name entries (2-aligned), DLL names. */
    buf = (BYTE *)calloc(hi - lo, 1);
    if (!buf) { why = "out of memory"; goto done; }
    pos = descEnd - lo;
    memcpy(buf, region, pos);
    pos = AlignUp(pos, step);
    qsort(ints, intCount, sizeof(*ints), CompareReloc);
    for (i = 0; i < intCount; i++) {
        ints[i].newRva = lo + pos;
        memcpy(buf + pos, region + (ints[i].oldRva - lo), ints[i].len);
        pos += ints[i].len;
    }
    for (i = 0; i < hnCount; i++) {
        pos = AlignUp(pos, 2);
        hn[i].newRva = lo + pos;
        memcpy(buf + pos, region + (hn[i].oldRva - lo), hn[i].len);
        pos += hn[i].len;
    }
    for (i = 0; i < nmCount; i++) {
        nm[i].newRva = lo + pos;
        memcpy(buf + pos, region + (nm[i].oldRva - lo), nm[i].len);
        pos += nm[i].len;
    }
    if (pos >= hi - lo)
        goto done; /* already compact */

    /* Rewrite references: descriptors and INT entries in the new buffer, unbound IAT entries in place. */
    for (i = 0; i < n; i++) {
        IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)buf + i;
        Reloc *r = FindReloc(nm, nmCount, d->Name);
        d->Name = r->newRva;
        if (d->OriginalFirstThunk) {
            DWORD t;
            ULONGLONG v;
            r = FindReloc(ints, intCount, d->OriginalFirstThunk);
            d->OriginalFirstThunk = r->newRva;
            for (t = r->newRva - lo; ; t += step) {
                v = 0;
                memcpy(&v, buf + t, step);
                if (v == 0)
                    break;
                if ((Reloc *)NULL != (r = FindReloc(hn, hnCount, (DWORD)v))) {
                    v = (v & ~(ULONGLONG)0xFFFFFFFF) | r->newRva;
                    memcpy(buf + t, &v, step);
                }
            }
        }
        if (descs[i].TimeDateStamp == 0) {
            DWORD t;
            ULONGLONG v;
            for (t = descs[i].FirstThunk; GetThunk(pe, t, &v) && v != 0; t += step) {
                Reloc *h = FindReloc(hn, hnCount, (DWORD)v);
                BOOL byOrd = pe->is64 ? (v & IMAGE_ORDINAL_FLAG64) != 0 : (v & IMAGE_ORDINAL_FLAG32) != 0;
                if (!byOrd && h)
                    SetThunk(pe, t, h->newRva);
            }
        }
    }
    memcpy(region, buf, hi - lo);
    dd->Size = descEnd - lo;
    freed = (hi - lo) - pos;
    printf("Compacted import area: %lu bytes of holes removed.\n", freed);
    trimmed = TrimSection(pe, lo + pos);
    if (trimmed)
        printf("Trimmed %lu bytes from the file.\n", trimmed);
    else
        printf("note: freed space stays as padding (section cannot shrink by a whole file-alignment unit).\n");

done:
    if (why)
        printf("note: import area not compacted (%s).\n", why);
    free(hn);
    free(nm);
    free(ints);
    free(owned);
    free(buf);
    return freed;
}

static DWORD ComputeChecksum(PeFile *pe)
{
    DWORD *checksumField = pe->is64 ? &pe->nt64->OptionalHeader.CheckSum : &pe->nt32->OptionalHeader.CheckSum;
    DWORD skip = (DWORD)((BYTE *)checksumField - pe->data);
    ULONGLONG sum = 0;
    DWORD i;

    for (i = 0; i + 1 < pe->size; i += 2) {
        if (i == skip || i == skip + 2)
            continue;
        sum += *(WORD *)(pe->data + i);
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    if (pe->size & 1) {
        sum += pe->data[pe->size - 1];
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum = (sum & 0xFFFF) + (sum >> 16);
    return (DWORD)sum + pe->size;
}

/* Picks the system ucrtbase.dll whose bitness matches the target image. */
static BOOL DefaultUcrtPath(PeFile *pe, char *out, size_t cch)
{
    char dir[MAX_PATH];
    UINT n = 0;
    BOOL wantWow = FALSE;

#ifdef _WIN64
    wantWow = !pe->is64;
#else
    {
        BOOL wow = FALSE;
        IsWow64Process(GetCurrentProcess(), &wow);
        if (wow && pe->is64) {
            /* 32-bit host on 64-bit Windows: reach the native System32 via Sysnative. */
            n = GetWindowsDirectoryA(dir, MAX_PATH);
            if (n == 0 || n >= MAX_PATH)
                return FALSE;
            return sprintf_s(out, cch, "%s\\Sysnative\\ucrtbase.dll", dir) > 0;
        }
    }
#endif
    if (wantWow)
        n = GetSystemWow64DirectoryA(dir, MAX_PATH);
    if (!wantWow || n == 0)
        n = GetSystemDirectoryA(dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        n = GetWindowsDirectoryA(dir, MAX_PATH);
        if (n == 0 || n >= MAX_PATH)
            return FALSE;
        return sprintf_s(out, cch, "%s\\System32\\ucrtbase.dll", dir) > 0;
    }
    return sprintf_s(out, cch, "%s\\ucrtbase.dll", dir) > 0;
}

static void Usage(void)
{
    fprintf(stderr,
            "usage: xucrt <full path of exe> [output path] [/ucrt <ucrtbase.dll path>]\n"
            "  Rewrites imports from VCRUNTIME140* and api-ms-win-crt-* to ucrtbase.dll.\n"
            "  Without an output path the input is patched in place.\n");
}

__forceinline static int xmain(int argc, char **argv)
{
    const char *inPath = NULL, *outPath = NULL, *ucrtArg = NULL;
    char ucrtPath[MAX_PATH];
    ExportTable ucrt;
    PeFile pe;
    BYTE *data;
    DWORD size;
    Stats st = { 0, 0 };
    int mergedAway = 0, dedupedNames = 0, strippedExtensions = 0;
    DWORD compacted = 0;
    IMAGE_DATA_DIRECTORY *sec;
    DWORD *checksumField;
    int i;

    printf("xucrt (c) 2026 jdp1024. All rights reserved.\n\n");

    for (i = 1; i < argc; i++) {
        if ((_stricmp(argv[i], "/ucrt") == 0 || _stricmp(argv[i], "-ucrt") == 0) && i + 1 < argc)
            ucrtArg = argv[++i];
        else if (!inPath)
            inPath = argv[i];
        else if (!outPath)
            outPath = argv[i];
        else {
            Usage();
            return 2;
        }
    }
    if (!inPath) {
        Usage();
        return 2;
    }

    data = ReadWholeFile(inPath, &size);
    if (!data || !ParsePe(&pe, data, size, inPath))
        return 1;
    if (pe.is64 ? (pe.nt64->FileHeader.Characteristics & IMAGE_FILE_DLL)
                : (pe.nt32->FileHeader.Characteristics & IMAGE_FILE_DLL))
        fprintf(stderr, "warning: '%s' is a DLL, patching anyway\n", inPath);

    if (ucrtArg)
        strcpy_s(ucrtPath, _countof(ucrtPath), ucrtArg);
    else if (!DefaultUcrtPath(&pe, ucrtPath, _countof(ucrtPath))) {
        fprintf(stderr, "error: cannot locate ucrtbase.dll\n");
        return 1;
    }
    memset(&ucrt, 0, sizeof(ucrt));
    if (!LoadExports(&ucrt, ucrtPath))
        return 1;
    if (ucrt.pe.machine != pe.machine)
        fprintf(stderr, "warning: machine mismatch (exe 0x%04X, %s 0x%04X)\n",
                 pe.machine, ucrtPath, ucrt.pe.machine);
    printf("Using exports of %s (%lu names)\n", ucrtPath, ucrt.numNames);

    if (!PatchImports(&pe, &ucrt, &st) || !PatchDelayImports(&pe, &ucrt, &st))
        return 1;
    if (!StripImportDllExtensions(&pe, &strippedExtensions))
        return 1;

    /* Merge even when nothing was renamed, so files patched by older builds get merged too. */
    dedupedNames = DedupeNames(&pe);
    if (!MergeImports(&pe, &mergedAway))
        return 1;
    compacted = CompactImports(&pe);

    if (st.converted == 0 && strippedExtensions == 0 && mergedAway == 0 && dedupedNames == 0 && compacted == 0) {
        printf("Nothing converted (%d descriptors skipped); file not modified.\n", st.skipped);
        return st.skipped ? 1 : 0;
    }

    checksumField = pe.is64 ? &pe.nt64->OptionalHeader.CheckSum : &pe.nt32->OptionalHeader.CheckSum;
    if (*checksumField != 0)
        *checksumField = ComputeChecksum(&pe);

    sec = DataDir(&pe, IMAGE_DIRECTORY_ENTRY_SECURITY);
    if (sec && sec->VirtualAddress)
        fprintf(stderr, "warning: the file is Authenticode-signed; the signature is now invalid\n");

    if (!outPath)
        outPath = inPath;
    if (!WriteWholeFile(outPath, pe.data, pe.size))
        return 1;

    printf("Converted %d descriptors, skipped %d. Output: %s\n\n", st.converted, st.skipped, outPath);
    return st.skipped ? 3 : 0;
}

#pragma comment(linker, "/entry:xucrt_entry")
#ifdef _DEBUG
#pragma comment(lib, "vcruntimed")
#pragma comment(lib, "ucrtd")
#else
#pragma comment(lib, "vcruntime")
#pragma comment(lib, "ucrt")
#endif
#pragma comment(lib, "kernel32")
#pragma comment(lib, "shell32")

__declspec(noreturn) void __cdecl xucrt_entry(void)
{
    int argc, i;
    LPWSTR *wideArgv = CommandLineToArgvW(GetCommandLineW(), &argc);
    char **argv = NULL;

    argv = (char **)xucrt_malloc(((size_t)argc + 1) * sizeof(*argv));
    for (i = 0; i < argc; i++) {
        int size = WideCharToMultiByte(CP_ACP, 0, wideArgv[i], -1, NULL, 0, NULL, NULL);
        argv[i] = (char *)xucrt_malloc((size_t)size);
        WideCharToMultiByte(CP_ACP, 0, wideArgv[i], -1, argv[i], size, NULL, NULL);
    }
    /* we leave allocated memory (wideArgv, argv and argv[...]) for the OS to clean up */
    exit(xmain(argc, argv));
}
