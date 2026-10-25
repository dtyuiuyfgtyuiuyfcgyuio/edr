# Session-scoped build driver for the 2026-09-12 multi-agent feature batch.
# Reproduces the vcvarsall environment explicitly (bat invocation is blocked),
# and uses an isolated build tree per CLAUDE.md concurrency rules.
param(
  [string]$Target = 'edr_native_tests',
  [switch]$Reconfigure
)

$ErrorActionPreference = 'Continue'

$vc   = 'D:\BT2\VC\Tools\MSVC\14.44.35207'
$sdk  = 'C:\Program Files (x86)\Windows Kits\10'
$v    = '10.0.22621.0'
$root = 'C:\Users\111\edr'
$tree = Join-Path $root 'build-team-0912'

$env:INCLUDE = "$vc\include;$vc\atlmfc\include;$sdk\Include\$v\ucrt;$sdk\Include\$v\um;$sdk\Include\$v\shared;$sdk\Include\$v\winrt;$sdk\Include\$v\cppwinrt"
$env:LIB     = "$vc\lib\x64;$vc\atlmfc\lib\x64;$sdk\Lib\$v\ucrt\x64;$sdk\Lib\$v\um\x64"
$env:Path    = "$vc\bin\Hostx64\x64;$sdk\bin\$v\x64;" + $env:Path

$nmake = "$vc\bin\Hostx64\x64\nmake.exe"

Set-Location $root

if ($Reconfigure -and (Test-Path $tree)) { Remove-Item -Recurse -Force $tree }

if (-not (Test-Path (Join-Path $tree 'CMakeCache.txt'))) {
  cmake -S . -B $tree -G 'NMake Makefiles' `
        -DCMAKE_MAKE_PROGRAM="$nmake" `
        -DCMAKE_BUILD_TYPE=Release `
        -DEDR_IMONITOR=OFF -DBUILD_TESTING=ON `
        -DCMAKE_SYSTEM_VERSION=$v *> (Join-Path $root '_team_cfg_0912.log')
  if ($LASTEXITCODE -ne 0) { "CONFIG_FAILED=$LASTEXITCODE"; exit 1 }
  "CONFIG_OK"
}

cmake --build $tree --target $Target *> (Join-Path $root "_team_build_0912_$Target.log")
"BUILD_EXIT=$LASTEXITCODE"
