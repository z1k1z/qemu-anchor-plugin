@echo off
setlocal
rem Produce and actually run the same freestanding program at four optimization levels.
for /f "delims=" %%I in ('"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath') do set "VSROOT=%%I"
if not defined VSROOT exit /b 2
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" || exit /b 3
if not exist build\msvc mkdir build\msvc
for %%O in (Od O1 O2 Ox) do (
    cl /W4 /%%O /GS- /Zl /Fobuild\msvc\compiler-%%O.obj tests\fixtures\compiler.c /link /nodefaultlib /subsystem:console /machine:x64 /entry:anchor_entry /map:build\msvc\compiler-%%O.map /out:build\msvc\compiler-%%O.exe || exit /b 4
    build\msvc\compiler-%%O.exe || exit /b 5
    echo Verified native MSVC /%%O
)
exit /b 0
