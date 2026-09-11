# run_all.ps1 - guest-side autonomous EDR kernel-driver smoke-test orchestrator.
# Runs as SYSTEM (scheduled task at boot) or as the autologon admin user (Run key).
# Idempotent: installs+loads edrdrv if needed (reboots ONCE for test-signing), then
# runs edr_ktest.exe and writes C:\edrvm\DONE.txt (PASS/FAIL/UNKNOWN/BUILD_FAIL).
$ErrorActionPreference = "Continue"
$root   = "C:\edrvm"
$drv    = "$root\driver"
$kt     = "$root\ktest"
$log    = "$root\run_all.log"
$marker = "$root\.ts_enabled"
function L($s){ "[$(Get-Date -Format 'HH:mm:ss')] $s" | Add-Content $log }

L("=== run_all start whoami=$(whoami) ===")
try { $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $isAdmin = $false }
L("isAdmin=$isAdmin")

$svc = $null
try { $svc = Get-Service edrdrv -ErrorAction SilentlyContinue } catch {}
if ($svc -and $svc.Status -eq 'Running') {
    L("edrdrv already RUNNING")
} else {
    L("edrdrv not running -> install+load")
    certutil -addstore -f Root "$drv\edr_test_signing.cer" *>&1 | ForEach-Object { L("cert: $_") }
    certutil -addstore -f TrustedPublisher "$drv\edr_test_signing.cer" *>&1 | ForEach-Object { L("certTP: $_") }
    bcdedit /set testsigning on *>&1 | ForEach-Object { L("ts: $_") }
    pnputil /add-driver "$drv\edrdrv.inf" /install *>&1 | ForEach-Object { L("pnputil: $_") }
    Start-Sleep -Seconds 3
    $r = sc start edrdrv 2>&1 | Out-String
    L("sc start: $r")
    if ($r -notmatch "RUNNING" -and $LASTEXITCODE -ne 0) {
        if (-not (Test-Path $marker)) {
            "1" | Set-Content $marker
            L("driver did not start; rebooting once to apply test-signing")
            shutdown /r /t 12 /f
            exit 0
        } else {
            L("driver failed after test-signing reboot; giving up on load")
        }
    }
}

$exe = "$kt\edr_ktest.exe"
if (-not (Test-Path $exe)) { L("FATAL: edr_ktest.exe missing"); "BUILD_FAIL" | Set-Content "$root\DONE.txt"; exit 1 }
$kr = & $exe 2>&1
$kr | ForEach-Object { L("ktest: $_") }
$joined = $kr -join "`n"
if ($joined -match "RESULT: PASS")       { "PASS"    | Set-Content "$root\DONE.txt"; L("RESULT=PASS") }
elseif ($joined -match "RESULT: FAIL")   { "FAIL"    | Set-Content "$root\DONE.txt"; L("RESULT=FAIL") }
else                                      { "UNKNOWN" | Set-Content "$root\DONE.txt"; L("RESULT=UNKNOWN") }
L("=== run_all end ===")
