$ErrorActionPreference = 'Continue'

$base = 'http://192.168.56.1:8765/files'
$upload = 'http://192.168.56.1:8765/upload'
$root = 'C:\edr'
$resultDir = Join-Path $root 'service-mode-result'
$resultPath = Join-Path $resultDir 'service-mode-result.json'

New-Item -ItemType Directory -Path $root, "$root\config", "$root\rules", "$root\logs", $resultDir -Force | Out-Null

function Download-File {
    param([string]$Rel, [string]$Out)
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$Rel" -OutFile $Out
}

function Upload-File {
    param([string]$Path, [string]$Name)
    if (Test-Path -LiteralPath $Path) {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        Invoke-WebRequest -UseBasicParsing -Method Post -Body $bytes -Uri "${upload}?name=$Name" | Out-Null
    }
}

$result = [ordered]@{
    started_at = (Get-Date).ToUniversalTime().ToString('o')
    computer_name = $env:COMPUTERNAME
    user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    is_admin = $false
    deployed = $false
    install_exit_code = $null
    install_log = $null
    service_exists = $false
    start_mode = $null
    state = $null
    process_id = $null
    pathname = $null
    can_start_before_login = $false
    success = $false
    failure = $null
}

try {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
    $result.is_admin = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $result.is_admin) { throw 'not running as administrator' }

    Get-Process -Name edr -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2

    Download-File 'build-phaseBC/edr.exe' "$root\edr.exe"
    Download-File 'rules/rules.json' "$root\rules\rules.json"

    foreach ($dll in 'vcruntime140.dll','vcruntime140_1.dll','msvcp140.dll','msvcp140_1.dll','msvcp140_2.dll','concrt140.dll') {
        $src = Join-Path 'C:\edr-test' $dll
        if (Test-Path -LiteralPath $src) {
            Copy-Item -LiteralPath $src -Destination (Join-Path $root $dll) -Force
        }
    }

    $config = [ordered]@{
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
        alerts_path = 'C:\edr\alerts.jsonl'
        redact = $true
        eventlog = $true
        rules_path = 'C:\edr\rules\rules.json'
        reporter = @{ enable = $false }
        response_channel = @{ enable = $false }
        auto_response = @{ enable = $false }
    }
    $configJson = $config | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText("$root\config\edr.config.json", $configJson, [System.Text.UTF8Encoding]::new($false))
    $result.deployed = $true

    $svc = Get-Service -Name edr -ErrorAction SilentlyContinue
    if ($svc) {
        Stop-Service -Name edr -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
        & "$root\edr.exe" --uninstall-service 2>&1 | Out-File -FilePath "$resultDir\uninstall.log" -Encoding utf8
        Start-Sleep -Seconds 2
    }

    $installOutput = & "$root\edr.exe" --install-service --config "$root\config\edr.config.json" --rules "$root\rules\rules.json" 2>&1
    $result.install_exit_code = $LASTEXITCODE
    $result.install_log = ($installOutput | Out-String)
    $installOutput | Out-File -FilePath "$resultDir\install.log" -Encoding utf8

    $svcObj = Get-CimInstance Win32_Service -Filter "Name='edr'" -ErrorAction SilentlyContinue
    if (-not $svcObj) { throw 'service not found after install' }
    Start-Service -Name edr -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 5
    $svcObj = Get-CimInstance Win32_Service -Filter "Name='edr'"

    $result.service_exists = $true
    $result.start_mode = $svcObj.StartMode
    $result.state = $svcObj.State
    $result.process_id = $svcObj.ProcessId
    $result.pathname = $svcObj.PathName
    $result.can_start_before_login = ($svcObj.StartMode -eq 'Auto' -and $svcObj.StartName -eq 'LocalSystem')
    $result.success = ($result.service_exists -and $result.start_mode -eq 'Auto' -and $result.state -eq 'Running')
    if (-not $result.success) { $result.failure = 'service installed but not Auto+Running' }
} catch {
    $result.failure = $_.Exception.Message
} finally {
    $result.completed_at = (Get-Date).ToUniversalTime().ToString('o')
    $result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $resultPath -Encoding UTF8
    Upload-File $resultPath 'edr_service_mode_result.json'
    Upload-File "$resultDir\install.log" 'edr_service_mode_install.log'
    Upload-File "$resultDir\uninstall.log" 'edr_service_mode_uninstall.log'
    Upload-File 'C:\edr\alerts.jsonl' 'edr_service_mode_alerts.jsonl'
}

Write-Host 'EDR_SERVICE_MODE_DONE'
