# Standalone compile probe for team sub-agents (session 2026-09-12).
# Usage:  & .\_team_probe.ps1 -Sources user\xxx_detector.cpp, tests\xxx_detector_tests.cpp
# Compiles each source to an object file in _probe_out\ and reports errors/warnings.
# Does NOT link and does NOT touch the shared build tree.
param(
  [Parameter(Mandatory=$true)][string[]]$Sources
)

$vc   = 'D:\BT2\VC\Tools\MSVC\14.44.35207'
$sdk  = 'C:\Program Files (x86)\Windows Kits\10'
$v    = '10.0.22621.0'
$root = 'C:\Users\111\edr'

$env:INCLUDE = "$vc\include;$vc\atlmfc\include;$sdk\Include\$v\ucrt;$sdk\Include\$v\um;$sdk\Include\$v\shared;$sdk\Include\$v\winrt;$sdk\Include\$v\cppwinrt"
$env:LIB     = "$vc\lib\x64;$vc\atlmfc\lib\x64;$sdk\Lib\$v\ucrt\x64;$sdk\Lib\$v\um\x64"
$env:Path    = "$vc\bin\Hostx64\x64;$sdk\bin\$v\x64;" + $env:Path

$cl = "$vc\bin\Hostx64\x64\cl.exe"
$outDir = Join-Path $root '_probe_out'
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }

Set-Location $root
$fail = 0
foreach ($s in $Sources) {
  if (-not (Test-Path $s)) { "MISSING_SOURCE: $s"; $fail++; continue }
  $base = [IO.Path]::GetFileNameWithoutExtension($s)
  $obj  = Join-Path $outDir "$base.obj"
  $log  = Join-Path $outDir "$base.probe.log"
  & $cl /nologo /std:c++17 /EHsc /W4 /utf-8 /D_CRT_SECURE_NO_WARNINGS `
        /c /I user /I common /I tests /I . $s "/Fo$obj" *> $log
  # cl writes diagnostics to stderr; capture merged above
  $txt = Get-Content $log -ErrorAction SilentlyContinue
  $errs = @($txt | Where-Object { $_ -match 'error [A-Z]+\d+' }).Count
  $warns = @($txt | Where-Object { $_ -match 'warning [A-Z]+\d+' }).Count
  $ok = ($LASTEXITCODE -eq 0) -and ($errs -eq 0)
  "PROBE $s -> exit=$LASTEXITCODE errors=$errs warnings=$warns $(if($ok){'OK'}else{'FAILED'})"
  if (-not $ok) { $fail++; $txt | Select-Object -First 40 | ForEach-Object { "   $_" } }
}
if ($fail -eq 0) { "ALL_PROBES_PASSED" } else { "PROBES_FAILED=$fail" }
