<# install_load_verify.ps1
   EDR kernel driver (edrdrv.sys) deploy + load + smoke verification.
   MUST be run AS ADMINISTRATOR inside the VM (the device object is
   SDDL-restricted to LocalSystem + Builtin Admins).

   Steps:
     1. Install the self-signed test root cert into Trusted Root CAs
        (+ TrustedPublisher) so the test-signed driver is trusted.
     2. Ensure Windows test-signing mode is ON (persists across reboots).
        If it was OFF, a reboot is required before the driver will load.
     3. Install the driver via pnputil (creates the edrdrv service).
     4. Start the edrdrv service (demand-start kernel driver).
     5. Verify: service state + edr.exe driver_protocol handshake.
#>
$ErrorActionPreference = "Continue"
$dir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$cert = Join-Path $dir "edr_test_signing.cer"
$inf  = Join-Path $dir "edrdrv.inf"
$sys  = Join-Path $dir "edrdrv.sys"
$edr  = Join-Path $dir "..\edr.exe"

function Banner($m){ Write-Host "`n==== $m ====" -ForegroundColor Cyan }

Banner "0. admin check"
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host "NOT ADMIN. Re-run this script elevated (Run as Administrator)." -ForegroundColor Red; exit 1 }
Write-Host "Running as: $($id.Name) (admin)"

Banner "1. install test root cert"
certutil -addstore -f Root $cert
certutil -addstore -f TrustedPublisher $cert

Banner "2. test-signing mode"
$before = (bcdedit /enum '{current}' | Select-String "testsigning").ToString()
Write-Host "before: $before"
bcdedit /set testsigning on | Out-Null
$after = (bcdedit /enum '{current}' | Select-String "testsigning").ToString()
Write-Host "after : $after"
$needReboot = $before -notmatch "Yes"
if ($needReboot) { Write-Host "testsigning was OFF -> reboot required before the driver loads." -ForegroundColor Yellow }

Banner "3. install driver (pnputil)"
pnputil /add-driver $inf /install

Banner "4. start service edrdrv"
sc start edrdrv
Start-Sleep 2

Banner "5. verify service state"
sc query edrdrv

Banner "6. kernel handshake via edr.exe driver_protocol"
if (Test-Path $edr) {
    & $edr --test driver_protocol
} else {
    Write-Host "edr.exe not found at $edr; skipping protocol handshake." -ForegroundColor Yellow
}

if ($needReboot) {
    Write-Host "`n>>> REBOOT NOW, then re-run this script (step 4-6 will then succeed)." -ForegroundColor Yellow
} else {
    Write-Host "`n>>> Driver load + verification complete (if service state = RUNNING and handshake passed)." -ForegroundColor Green
}
