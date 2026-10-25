@echo off
rem Session-scoped build tree for the 2026-09-12 multi-agent feature batch.
rem Isolated from build\ and other sessions' trees per CLAUDE.md concurrency rules.
call "D:\BT2\VC\Auxiliary\Build\vcvarsall.bat" amd64 10.0.22621.0 >nul

set _VC=D:\BT2\VC\Tools\MSVC\14.44.35207
set _SDK=C:\Program Files (x86)\Windows Kits\10
set _SDKV=10.0.22621.0
set INCLUDE=%_VC%\include;%_VC%\atlmfc\include;%_SDK%\Include\%_SDKV%\ucrt;%_SDK%\Include\%_SDKV%\um;%_SDK%\Include\%_SDKV%\shared;%_SDK%\Include\%_SDKV%\winrt;%_SDK%\Include\%_SDKV%\cppwinrt
set LIB=%_VC%\lib\x64;%_VC%\atlmfc\lib\x64;%_SDK%\Lib\%_SDKV%\ucrt\x64;%_SDK%\Lib\%_SDKV%\um\x64

if not exist build-team-0912\CMakeCache.txt (
  cmake -S . -B build-team-0912 -G "NMake Makefiles" ^
    -DCMAKE_MAKE_PROGRAM=%_VC%\bin\Hostx64\x64\nmake.exe ^
    -DCMAKE_BUILD_TYPE=Release -DEDR_IMONITOR=OFF -DBUILD_TESTING=ON ^
    -DCMAKE_SYSTEM_VERSION=%_SDKV% > _team_cfg_0912.log 2>&1
  if errorlevel 1 exit /b 1
)
cmake --build build-team-0912 --target edr_native_tests > _team_build_0912.log 2>&1
exit /b %ERRORLEVEL%
