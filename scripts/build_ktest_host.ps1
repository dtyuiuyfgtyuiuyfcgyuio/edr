# build_ktest_host.ps1 - compile edr_ktest.cpp on the HOST using the same
# glob + array-argument trick that makes edr_driver_build.ps1 work around the
# non-ASCII VC install path. Output: <out>\edr_ktest.exe (user-mode, /MT).
$ErrorActionPreference = "Stop"
$out  = "C:\Users\111\edr\vm_results"
$Src  = "C:\Users\111\edr\user\edr_ktest.cpp"
$Obj  = "$out\edr_ktest.obj"
$Exe  = "$out\edr_ktest.exe"
$log  = "$out\ktest_host_build.log"
function L($s){ Add-Content -Path $log -Value $s }

L("=== build_ktest_host @ $(Get-Date) ===")
$cl = (Get-ChildItem -Path 'D:\*\VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe' -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1).FullName
$link = (Get-ChildItem -Path 'D:\*\VC\Tools\MSVC\*\bin\Hostx64\x64\link.exe' -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1).FullName
if (-not $cl -or -not $link) { L("FATAL: MSVC toolchain not found on D:"); exit 2 }
L("cl  = $cl")
L("link= $link")

# user-mode SDK include/lib paths. Use the single complete user-mode SDK
# (10.0.22621.0) for um + shared + ucrt to avoid version-mismatch header gaps.
$kits = 'C:\Program Files (x86)\Windows Kits\10'
$ver  = '10.0.22621.0'
$um   = "$kits\Include\$ver\um"
$sh   = "$kits\Include\$ver\shared"
$ucrt = "$kits\Include\$ver\ucrt"
$libx = "$kits\Lib\$ver\um\x64"
$libu = "$kits\Lib\$ver\ucrt\x64"
# cl.exe launched from the non-ASCII VC path can't auto-resolve its own
# include/lib dirs, so derive them explicitly from the cl.exe location.
$clDir    = Split-Path $cl
$msvcRoot = Split-Path (Split-Path (Split-Path $clDir))   # ...\VC\Tools\MSVC\<ver>
$msvcInc  = Join-Path $msvcRoot "include"
$msvcLib  = Join-Path $msvcRoot "lib\x64"
L("msvcInc=$msvcInc")
L("msvcLib=$msvcLib")
# Set INCLUDE/LIB so cl/link can resolve their own + default libs (uuid.lib etc.)
# even though we launched from the non-ASCII VC path without vcvars.
$env:INCLUDE = "$um;$sh;$ucrt;$msvcInc"
$env:LIB     = "$libx;$libu;$msvcLib"
# clean stale outputs so a real rebuild is verifiable
if (Test-Path $Obj) { Remove-Item $Obj -Force }
if (Test-Path $Exe) { Remove-Item $Exe -Force }
$inc  = @("/I$um","/I$sh","/I$ucrt","/I$msvcInc")

$cf = @('/nologo','/MT','/O2','/EHsc','/DWIN32','/D_WIN32_WINNT=0x0A00','/D_CRT_SECURE_NO_WARNINGS') + $inc
& $cl @($cf) "/Fo$Obj" "$Src" 2>&1 | ForEach-Object { L("cl: $_") }
if (-not (Test-Path $Obj)) { L("FATAL: compile failed"); exit 3 }
L("compile OK")

$lf = @('/nologo','/SUBSYSTEM:CONSOLE',"/LIBPATH:$libx","/LIBPATH:$libu","/LIBPATH:$msvcLib","$libx\kernel32.lib",'oldnames.lib','libucrt.lib')
& $link @($lf) "/OUT:$Exe" "$Obj" 2>&1 | ForEach-Object { L("link: $_") }
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $Exe)) { L("FATAL: link failed"); if (Test-Path $Exe) { Remove-Item $Exe -Force }; exit 4 }
L("BUILD OK -> $Exe ($( (Get-Item $Exe).Length ) bytes)")
L("=== build_ktest_host done ===")
