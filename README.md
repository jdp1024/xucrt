# Purpose

I always prefer slim executables, and redundant runtime dependencies have always bothered me.

Microsoft introduced `ucrtbase` as the next-generation C runtime, then continued to split common
runtime imports across `VCRUNTIME140.dll` and several API-set DLLs whose long names bring no any
good.

To make runtime imports point directly and consistently at `ucrtbase.dll`, I wrote `xucrt`,
also to remove the `.dll` extension from imported DLL names.

# xucrt

`xucrt` rewrites a PE executable or DLL's imports from Visual C++ runtime and API-set DLLs to
`ucrtbase.dll`.

It replaces import descriptors for:

- `VCRUNTIME140*.dll`
- `api-ms-win-crt-*.dll`

Note: The matching functions are also checked against the export table of `ucrtbase.dll`. A
descriptor is converted only when every named import is available in that UCRT export table.

## Build

Open a Visual Studio developer prompt, then run:

```bat
build.bat
```

The script builds `xucrt.exe` for the native architecture and then runs the
utility on a temporary copy of itself.

You can select a target architecture and build type:

```bat
build.bat x64
build.bat x86
build.bat arm64
build.bat x64 debug
```

When no architecture is supplied, `build.bat` uses an existing developer prompt
if available, otherwise it defaults to x64 and locates the Visual Studio C++
tools automatically.

## Usage

```text
xucrt <full path of exe> [output path] [/ucrt <ucrtbase.dll path>]
```

Patch a file in place:

```bat
xucrt.exe "C:\tools\example.exe"
```

Write to a separate output file:

```bat
xucrt.exe "C:\tools\example.exe" "C:\tools\example-patched.exe"
```

Use a specific UCRT library:

```bat
xucrt.exe "C:\tools\example.exe" "C:\tools\example-patched.exe" /ucrt "C:\Windows\System32\ucrtbase.dll"
```

If no output path is supplied, the input file is overwritten directly.

If no `/ucrt` path is supplied, `xucrt` selects `ucrtbase.dll` based on the target executable
architecture and the host Windows directory layout.

## What it changes

- Normal PE import descriptors
- Delay-load import descriptors
- Removes the trailing `.dll` extension from every normal and delay-load DLL name
- Prints each DLL name before and after removing its `.dll` extension
- Import hints for functions exported by UCRT
- Bound import information invalidated by the rewrite
- Duplicate UCRT DLL name strings and adjacent import descriptors when they can
  be safely merged

The utility recalculates the PE checksum after making changes. It leaves the
IAT/INT layout intact rather than moving code or data. Unsigned files should
remain usable after patching, subject to the compatibility checks and
limitations described below.

## Safety checks and limitations

- Ordinal imports cannot be mapped to UCRT and are skipped.
- An entire descriptor is left unchanged if any of its named imports are missing
  from `ucrtbase.dll`.
- UCRT conversion skips bound imports without an original thunk table.
- VA-based legacy delay-import descriptors are skipped for UCRT conversion, but
  their DLL names still have the `.dll` extension removed.
- Processing stops rather than changing a bound import name when it has no
  original thunk table, since its bound IAT cannot be safely restored.
- Authenticode-signed files are reported as having an invalidated signature
  after modification. You should re-sign any Authenticode-signed binary after patching.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success, or no changes were needed |
| `1` | A processing or file error, or descriptors were skipped with no modification |
| `2` | Invalid command-line usage |
| `3` | Changes were written, but at least one descriptor was skipped |
