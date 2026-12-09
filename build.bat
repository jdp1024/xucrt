@echo off
rem Builds xucrt.exe with MSVC and runs it on itself. Usage: build.bat [x64^|x86^|arm64] [debug]
setlocal

set "ARCH=%~1"
set "CFLAGS=/Zo- /Zc:inline,tlsGuards- /nologo /std:c17 /W3 /MD /DNDEBUG /EHs-c- /O1 /GR- /Gw /Gy /Oy /GL /GF /GS- /Ob1 /Oi /volatileMetadata- /UUNICODE /U_UNICODE /D_CRT_SECURE_NO_WARNINGS"
set "CRTLIBS=ucrt.lib vcruntime.lib"
if /i "%~2"=="debug" (
    set "CFLAGS=/nologo /W4 /Od /Zi /MDd /GS- /UUNICODE /U_UNICODE /D_CRT_SECURE_NO_WARNINGS"
    set "CRTLIBS=ucrtd.lib vcruntimed.lib"
)

rem Reuse an already configured developer prompt when no architecture is requested.
if not "%ARCH%"=="" goto setup
where cl >nul 2>nul
if not errorlevel 1 goto build
set "ARCH=x64"

:setup
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo error: vswhere.exe not found; install Visual Studio with the C++ workload.
    exit /b 1
)
set "VSDIR="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR (
    echo error: no Visual Studio installation with C++ tools found.
    exit /b 1
)

set "HOSTARCH=amd64"
if /i "%PROCESSOR_ARCHITECTURE%"=="x86" set "HOSTARCH=x86"
if /i "%PROCESSOR_ARCHITECTURE%"=="ARM64" set "HOSTARCH=arm64"
set "TARGET=%ARCH%"
if /i "%ARCH%"=="x64" set "TARGET=amd64"
set "VCARG=%HOSTARCH%_%TARGET%"
if /i "%HOSTARCH%"=="%TARGET%" set "VCARG=%TARGET%"

call "%VSDIR%\VC\Auxiliary\Build\vcvarsall.bat" %VCARG% >nul
if errorlevel 1 (
    echo error: vcvarsall.bat failed for %VCARG%.
    exit /b 1
)

:build
pushd "%~dp0"
cl %CFLAGS% xucrt.c /Fe:xucrt.exe /link kernel32.lib shell32.lib %CRTLIBS% /ENTRY:xucrt_entry /LTCG /FIXED /stub:stub.bin /merge:.rdata=.text /DYNAMICBASE:NO /SUBSYSTEM:CONSOLE /nocoffgrpinfo /EMITVOLATILEMETADATA:NO /emittoolversioninfo:no
set "RC=%ERRORLEVEL%"
if exist xucrt.obj del xucrt.obj
popd
if not "%RC%"=="0" (
    echo build failed.
    exit /b %RC%
)
echo built %~dp0xucrt.exe

rem Run a temporary copy so the built executable is not locked during patching.
set "SELFDIR=%TEMP%\xucrt-build-%RANDOM%-%RANDOM%"
mkdir "%SELFDIR%" || (
    echo error: could not create temporary directory "%SELFDIR%".
    exit /b 1
)
copy /b "%~dp0xucrt.exe" "%SELFDIR%\xucrt.exe" >nul
if errorlevel 1 (
    echo error: could not copy xucrt to "%SELFDIR%".
    rmdir "%SELFDIR%"
    exit /b 1
)
"%SELFDIR%\xucrt.exe" "%~dp0xucrt.exe"
set "RC=%ERRORLEVEL%"
del "%SELFDIR%\xucrt.exe"
if errorlevel 1 (
    echo error: could not remove temporary executable.
    exit /b 1
)
rmdir "%SELFDIR%"
if errorlevel 1 (
    echo error: could not remove temporary directory "%SELFDIR%".
    exit /b 1
)
if not "%RC%"=="0" (
    if "%RC%"=="1" (
        rem Exit 1 means no modification was needed or a descriptor was skipped.
    ) else if "%RC%"=="3" (
        rem Exit 3 means changes were written with one or more descriptors skipped.
    ) else (
        echo error: self-processing failed with exit code %RC%.
        exit /b %RC%
    )
)
if exist "%~dp0xucrt.exe.bak" (
    del "%~dp0xucrt.exe.bak"
    if exist "%~dp0xucrt.exe.bak" (
        echo error: could not remove xucrt.exe.bak.
        exit /b 1
    )
)
echo self-processing complete.
exit /b 0
