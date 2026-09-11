$ErrorActionPreference = "Stop"
$SharePath = "\\vboxsvr\edr_share"
$InstallRoot = "C:\edr"

Write-Host "=== EDR Service Installation ==="
Write-Host "[1/7] Mounting shared folder..."
if (-not (Test-Path $SharePath)) {
    net use Z: $SharePath /persistent:no 2>&1 | Out-Null
    $SharePath = "Z:\"
}
if (-not (Test-Path $SharePath)) {
    Write-Host "FAILED: Cannot access shared folder"
    exit 1
}
Write-Host "OK: Shared folder mounted"

Write-Host "[2/7] Creating directories..."
foreach ($d in "$InstallRoot","$InstallRoot\config","$InstallRoot\rules","$InstallRoot\logs") {
    New-Item -ItemType Directory -Path $d -Force | Out-Null
}

Write-Host "[3/7] Cleaning old version..."
$s = Get-Service -Name edr -ErrorAction SilentlyContinue
if ($s) { Stop-Service edr -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
$p = Get-Process -Name edr -ErrorAction SilentlyContinue
if ($p) { Stop-Process -Name edr -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }

Write-Host "[4/7] Copying EDR files..."
$src = "$SharePath\build-integrated\edr.exe"
if (-not (Test-Path $src)) { $src = "$SharePath\build-phaseBC\edr.exe" }
if (-not (Test-Path $src)) { $src = "$SharePath\build-phaseA-fix\edr.exe" }
if (-not (Test-Path $src)) { Write-Host "FAILED: edr.exe not found"; exit 1 }
Copy-Item $src "$InstallRoot\edr.exe" -Force
Write-Host "OK: edr.exe copied"

$rs = "$SharePath\rules\rules.json"
if (Test-Path $rs) { Copy-Item $rs "$InstallRoot\rules\rules.json" -Force } else { "[]" | Out-File "$InstallRoot\rules\rules.json" -Encoding utf8 }
foreach ($name in @("silverfox_ioc.v2.json", "silverfox_ioc.json")) {
    $iocSrc = "$SharePath\rules\$name"
    if (Test-Path $iocSrc) { Copy-Item $iocSrc "$InstallRoot\rules\$name" -Force } else { Write-Host "WARN: $name not found, continuing" }
}

Write-Host "[5/7] Copying runtime DLLs..."
$dlls = @("vcruntime140.dll","vcruntime140_1.dll","msvcp140.dll","msvcp140_1.dll","msvcp140_2.dll","concrt140.dll")
$cnt = 0
foreach ($dll in $dlls) {
    $dllSrc = "$SharePath\build-integrated\$dll"
    if (Test-Path $dllSrc) { Copy-Item $dllSrc "$InstallRoot\$dll" -Force; $cnt++ }
    elseif (Test-Path "C:\edr-test\$dll") { Copy-Item "C:\edr-test\$dll" "$InstallRoot\$dll" -Force; $cnt++ }
    elseif (Test-Path "$env:SystemRoot\System32\$dll") { Copy-Item "$env:SystemRoot\System32\$dll" "$InstallRoot\$dll" -Force; $cnt++ }
}
Write-Host "OK: $cnt DLLs copied"

Write-Host "[6/7] Writing config file..."
$config = @{
    enable_driver_collector = $false
    enable_file_fallback = $true
    enable_net_fallback = $true
    enable_reg_baseline = $false
    enable_reg_watch = $true
    enable_proc_etw = $true
    enable_proc_poll = $true
    enable_rat_analyzer = $false
    enable_imonitor = $false
    enable_sysmon = $false
    enable_security_log = $false
    enable_wmi_collector = $false
    enable_taskscheduler_log = $false
    enable_defender_log = $false
    enable_powershell_log = $false
    enable_startup_watch = $false
    enable_image_load = $false
    enable_privilege_esc = $false
    enable_dns_etw = $false
    enable_usb_monitor = $false
    enable_listener_monitor = $false
    enable_service_monitor = $false
    enable_critical_process_monitor = $false
    enable_fim_monitor = $false
    enable_share_monitor = $false
    enable_host_isolation = $false
    enable_process_tree_enrich = $false
    alerts_path = "C:\edr\alerts.jsonl"
    redact = $true
    eventlog = $true
    rules_path = "C:\edr\rules\rules.json"
    reporter = @{ enable = $false }
    response_channel = @{ enable = $false }
    auto_response = @{ enable = $false }
}
$config | ConvertTo-Json -Depth 10 | Set-Content "$InstallRoot\config\edr.config.json" -Encoding utf8
Write-Host "OK: Config file written"

Write-Host "[7/7] Installing Windows service..."
& "$InstallRoot\edr.exe" --uninstall-service 2>&1 | Out-Null
Start-Sleep 2
$output = & "$InstallRoot\edr.exe" --install-service --config "$InstallRoot\config\edr.config.json" --rules "$InstallRoot\rules\rules.json" 2>&1
$exitCode = $LASTEXITCODE
if ($output) { $output | ForEach-Object { Write-Host "  $_" } }
if ($exitCode -ne 0) { Write-Host "FAILED: Service install failed (exit code: $exitCode)"; exit 1 }
Write-Host "OK: Service registered"

Start-Service edr -ErrorAction SilentlyContinue
if ((Get-Service edr).Status -eq "Running") { Write-Host "OK: Service started" }
else { Write-Host "WARNING: Service starting..." }

$svc = Get-CimInstance Win32_Service -Filter "Name='edr'"
Write-Host "`n=== Service Status ==="
Write-Host "  Name: $($svc.Name)"
Write-Host "  StartType: $($svc.StartMode)"
Write-Host "  State: $($svc.State)"
Write-Host "  Account: $($svc.StartName)"
if ($svc.StartMode -eq "Auto" -and $svc.StartName -eq "LocalSystem") {
    Write-Host "  *** Supports pre-login auto-start ***"
} else {
    Write-Host "  WARNING: May not auto-start before login"
}

Write-Host "`n=== EDR Installation Complete ==="
