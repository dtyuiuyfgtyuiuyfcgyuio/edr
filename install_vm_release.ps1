#Requires -RunAsAdministrator
<#
.SYNOPSIS
    EDR Agent Windows Service 安装脚本（Release 构建，通过 VirtualBox 共享文件夹安装）
.DESCRIPTION
    在虚拟机内以管理员权限运行此脚本，自动完成：
    1. 从 VirtualBox 共享文件夹 \\vboxsvr\edr_share 复制 Release 版 EDR 文件
    2. 安装并启动 Windows 服务（SERVICE_AUTO_START，LocalSystem 账户）
    3. 验证服务状态
#>

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$SharePath = '\\vboxsvr\edr_share'
$InstallRoot = 'C:\edr'
$ConfigDir = Join-Path $InstallRoot 'config'
$RulesDir = Join-Path $InstallRoot 'rules'
$LogsDir = Join-Path $InstallRoot 'logs'
$ServiceName = 'edr'

function Write-Step {
    param([string]$Message, [string]$Color = 'Cyan')
    Write-Host "`n==> $Message" -ForegroundColor $Color
}

function Write-Ok {
    param([string]$Message)
    Write-Host "    [OK] $Message" -ForegroundColor Green
}

function Write-Err {
    param([string]$Message)
    Write-Host "    [FAIL] $Message" -ForegroundColor Red
}

# 1. 权限检查
Write-Step 'Checking administrator privileges'
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Err 'Administrator privileges required!'
    exit 1
}
Write-Ok 'Running with administrator privileges'

# 2. 挂载共享文件夹
Write-Step 'Mounting VirtualBox shared folder'
$shareMounted = $false
if (Test-Path $SharePath) {
    Write-Ok "Shared folder available: $SharePath"
    $shareMounted = $true
} else {
    try {
        net use Z: $SharePath /persistent:no 2>&1 | Out-Null
        if (Test-Path 'Z:\') {
            $SharePath = 'Z:\'
            $shareMounted = $true
            Write-Ok 'Shared folder mounted to Z:'
        }
    } catch {
        Write-Err "Cannot mount shared folder: $_"
    }
}

if (-not $shareMounted) {
    Write-Err 'Cannot access shared folder, ensure VirtualBox Guest Additions is installed'
    exit 1
}

# 3. 创建目录结构
Write-Step 'Creating directory structure'
foreach ($dir in $InstallRoot, $ConfigDir, $RulesDir, $LogsDir) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}
Write-Ok "Install directory: $InstallRoot"

# 4. 停止并卸载旧服务
Write-Step 'Cleaning previous installation'
$oldSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($oldSvc) {
    Write-Host '    Stopping old service...'
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}
$oldProc = Get-Process -Name edr -ErrorAction SilentlyContinue
if ($oldProc) {
    Write-Host '    Terminating old process...'
    Stop-Process -Name edr -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

# 5. 复制 Release 版 EDR 文件
Write-Step 'Copying Release EDR files'

# 使用 Release 构建 (build-windows-off-22621)
$edrCandidates = @(
    "$SharePath\build-windows-off-22621\edr.exe",
    "$SharePath\build-phaseBC\edr.exe"
)

$edrSrc = $null
foreach ($c in $edrCandidates) {
    if (Test-Path $c) {
        $edrSrc = $c
        break
    }
}

if (-not $edrSrc) {
    Write-Err "Release edr.exe not found in any build directory"
    exit 1
}

Copy-Item -LiteralPath $edrSrc -Destination "$InstallRoot\edr.exe" -Force
Write-Ok "edr.exe (Release) copied from: $edrSrc"

# 复制 VM 配置文件
$configSrc = "$SharePath\config\edr.vm.config.json"
if (Test-Path $configSrc) {
    Copy-Item $configSrc -Destination "$ConfigDir\edr.config.json" -Force
    Write-Ok 'VM config copied'
} else {
    # fallback to main config
    $configSrc = "$SharePath\config\edr.config.json"
    if (Test-Path $configSrc) {
        Copy-Item $configSrc -Destination "$ConfigDir\edr.config.json" -Force
        Write-Ok 'Main config copied (fallback)'
    } else {
        Write-Err 'No config file found'
        exit 1
    }
}

# 复制 rules.json
$rulesSrc = "$SharePath\rules\rules.json"
if (Test-Path $rulesSrc) {
    Copy-Item $rulesSrc -Destination "$RulesDir\rules.json" -Force
    Write-Ok 'rules.json copied'
} else {
    '[]' | Out-File -FilePath "$RulesDir\rules.json" -Encoding utf8
    Write-Host '    [WARN] rules.json not found, created empty rules'
}

foreach ($name in @('silverfox_ioc.v2.json', 'silverfox_ioc.json')) {
    $iocSrc = "$SharePath\rules\$name"
    if (Test-Path $iocSrc) {
        Copy-Item $iocSrc -Destination "$RulesDir\$name" -Force
        Write-Ok "$name copied"
    } else {
        Write-Host "    [WARN] $name not found, continuing without it"
    }
}

# 6. 复制 VC++ 运行时 DLL（Release 版）
Write-Step 'Copying VC++ runtime DLLs'
$dlls = @('vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll', 'msvcp140_1.dll', 'msvcp140_2.dll', 'concrt140.dll')
$dllCopied = 0
foreach ($dll in $dlls) {
    # 从 deploy/vm_package 复制
    $src = "$SharePath\deploy\vm_package\$dll"
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination "$InstallRoot\$dll" -Force
        $dllCopied++
        continue
    }
    # 从系统目录复制
    $sysSrc = "$env:SystemRoot\System32\$dll"
    if (Test-Path -LiteralPath $sysSrc) {
        Copy-Item -LiteralPath $sysSrc -Destination "$InstallRoot\$dll" -Force
        $dllCopied++
    }
}
if ($dllCopied -gt 0) {
    Write-Ok "Copied $dllCopied runtime DLLs"
} else {
    Write-Host '    [WARN] No VC++ runtime DLLs copied, EDR may not start'
}

# 7. 卸载旧服务并安装新服务
Write-Step 'Installing Windows service'

# 先尝试卸载旧服务
$uninstallOutput = & "$InstallRoot\edr.exe" --uninstall-service 2>&1
if ($LASTEXITCODE -eq 0) {
    Write-Ok 'Old service uninstalled'
    Start-Sleep -Seconds 2
}

# 安装新服务
Write-Host '    Executing service installation...'
$installOutput = & "$InstallRoot\edr.exe" --install-service `
    --config "$ConfigDir\edr.config.json" `
    --rules "$RulesDir\rules.json" 2>&1
$installExitCode = $LASTEXITCODE

if ($installOutput) {
    $installOutput | ForEach-Object { Write-Host "    $_" }
}

if ($installExitCode -ne 0) {
    Write-Err "Service installation failed (exit code: $installExitCode)"
    exit 1
}
Write-Ok 'Service registered successfully'

# 8. 启动服务
Write-Step 'Starting EDR service'
try {
    Start-Service -Name $ServiceName -ErrorAction Stop
    Write-Ok 'Service start command sent'
} catch {
    Write-Err "Service start failed: $_"
}
Start-Sleep -Seconds 5

# 9. 验证服务状态
Write-Step 'Verifying service status'
$svcObj = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
if (-not $svcObj) {
    Write-Err 'Service not found!'
    exit 1
}

Write-Host "    Service Name:     $($svcObj.Name)"
Write-Host "    Display Name:     $($svcObj.DisplayName)"
Write-Host "    Start Type:       $($svcObj.StartMode)"
Write-Host "    Account:          $($svcObj.StartName)"
Write-Host "    State:            $($svcObj.State)"
Write-Host "    Process ID:       $($svcObj.ProcessId)"
Write-Host "    Executable Path:  $($svcObj.PathName)"

$canStartBeforeLogin = ($svcObj.StartMode -eq 'Auto' -and $svcObj.StartName -eq 'LocalSystem')
Write-Host ""
if ($canStartBeforeLogin) {
    Write-Host "    *** Service configured as Auto (LocalSystem), can start before login ***"
} else {
    Write-Host '    [WARN] Service may not start before login'
}

# 10. 检查运行状态
Write-Step 'Checking EDR runtime status'
Start-Sleep -Seconds 3
$alertsPath = "$InstallRoot\alerts.jsonl"
if (Test-Path -LiteralPath $alertsPath) {
    $alertCount = (Get-Content -LiteralPath $alertsPath -ErrorAction SilentlyContinue | Measure-Object -Line).Lines
    Write-Ok "Alerts file exists, $alertCount records"
} else {
    Write-Host '    Alerts file not yet created (normal for just-started EDR)'
}

$edrProc = Get-Process -Name edr -ErrorAction SilentlyContinue
if ($edrProc) {
    Write-Ok "EDR process running (PID: $($edrProc.Id))"
} else {
    Write-Err 'EDR process not running!'
}

Write-Host "`n========================================"
Write-Host '  EDR Service Installation Complete!'
Write-Host '========================================'
Write-Host ''
Write-Host 'Common commands:'
Write-Host '  Check service:  Get-Service edr'
Write-Host '  Stop service:   Stop-Service edr'
Write-Host '  Start service:  Start-Service edr'
Write-Host '  Uninstall:      C:\edr\edr.exe --uninstall-service'
Write-Host '  View alerts:    Get-Content C:\edr\alerts.jsonl -Tail 20'
Write-Host ''
