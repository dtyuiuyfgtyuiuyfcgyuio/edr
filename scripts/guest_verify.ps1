# Run inside the Windows 10 guest after edr.exe / tests / rules are copied to C:\edr
$ErrorActionPreference = "Stop"
Set-Location C:\edr
New-Item -ItemType Directory -Path C:\edr\out -Force | Out-Null

Write-Host "[1] native detection-rule tests"
& .\edr_native_tests.exe --detection-rules
if ($LASTEXITCODE -ne 0) { throw "native tests failed: $LASTEXITCODE" }

Write-Host "[2] selftest (lolbin + ransom precursor enabled)"
& .\edr.exe --selftest --config C:\edr\config\edr.config.json --rules C:\edr\rules\rules.json
if ($LASTEXITCODE -ne 0) { throw "selftest failed: $LASTEXITCODE" }

Write-Host "[3] safe live probes (no destructive commands)"
cmd /c "where ntdsutil"
cmd /c "where tscon"
cmd /c "netsh interface portproxy show all"

Write-Host "guest verification finished"
