#Requires -RunAsAdministrator
<#
.SYNOPSIS
    EDR Agent Windows Service 一键安装脚本
.DESCRIPTION
    在虚拟机内以管理员权限运行此脚本，自动完成：
    1. 从宿主机 HTTP 文件服务器下载 EDR 可执行文件和规则
    2. 配置 VC++ 运行时库
    3. 写入 EDR 配置文件
    4. 安装并启动 Windows 服务（SERVICE_AUTO_START，LocalSystem 账户）
    5. 验证服务状态
.NOTES
    运行前请确保宿主机文件服务器已启动（端口 8765）
    用法：以管理员身份打开 PowerShell，然后运行：
          powershell -NoProfile -ExecutionPolicy Bypass -File install_edr_service.ps1
#>

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

# ============================================================
# 配置区域 - 根据实际环境修改
# ============================================================
$HostIPs = @('10.0.2.2', '192.168.56.1', '192.168.1.102')  # 宿主机 IP 候选列表 (NAT网关, Host-Only, WLAN)
$HostPort = 8765
$InstallRoot = 'C:\edr'
$ConfigDir = Join-Path $InstallRoot 'config'
$RulesDir = Join-Path $InstallRoot 'rules'
$LogsDir = Join-Path $InstallRoot 'logs'
$ServiceName = 'edr'

# ============================================================
# 辅助函数
# ============================================================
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

function Test-HostReachable {
    param([string]$IP, [int]$Port)
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $result = $tcp.BeginConnect($IP, $Port, $null, $null)
        $success = $result.AsyncWaitHandle.WaitOne(2000, $false)
        if ($success) {
            $tcp.EndConnect($result)
            $tcp.Close()
            return $true
        }
        $tcp.Close()
        return $false
    } catch {
        return $false
    }
}

# ============================================================
# 1. 权限检查
# ============================================================
Write-Step '检查管理员权限'
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Err '需要管理员权限！请右键 PowerShell -> 以管理员身份运行'
    exit 1
}
Write-Ok '当前以管理员权限运行'

# ============================================================
# 2. 检测宿主机可达 IP
# ============================================================
Write-Step '检测宿主机文件服务器连通性'
$BaseUrl = $null
foreach ($ip in $HostIPs) {
    if (Test-HostReachable -IP $ip -Port $HostPort) {
        $BaseUrl = "http://${ip}:${HostPort}/files"
        Write-Ok "宿主机可达: $ip:$HostPort"
        break
    }
}
if (-not $BaseUrl) {
    Write-Err '无法连接到宿主机文件服务器，请确认:'
    Write-Host '    1. 宿主机已启动文件服务器 (python vm_file_server.py, 端口 8765)' -ForegroundColor Yellow
    Write-Host '    2. 虚拟机网络可访问宿主机' -ForegroundColor Yellow
    exit 1
}

# ============================================================
# 3. 创建目录结构
# ============================================================
Write-Step '创建目录结构'
foreach ($dir in $InstallRoot, $ConfigDir, $RulesDir, $LogsDir) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}
Write-Ok "安装目录: $InstallRoot"

# ============================================================
# 4. 停止并卸载旧服务（如存在）
# ============================================================
Write-Step '清理旧版本'
$oldSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($oldSvc) {
    Write-Host '    停止旧服务...' -ForegroundColor Yellow
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}
$oldProc = Get-Process -Name edr -ErrorAction SilentlyContinue
if ($oldProc) {
    Write-Host '    终止旧进程...' -ForegroundColor Yellow
    Stop-Process -Name edr -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

# ============================================================
# 5. 下载 EDR 可执行文件
# ============================================================
Write-Step '下载 EDR 组件'
try {
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/build-phaseBC/edr.exe" -OutFile "$InstallRoot\edr.exe"
    Write-Ok 'edr.exe 下载完成'
} catch {
    Write-Err "下载 edr.exe 失败: $_"
    exit 1
}

try {
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/rules/rules.json" -OutFile "$RulesDir\rules.json"
    Write-Ok 'rules.json 下载完成'
} catch {
    Write-Err "下载 rules.json 失败: $_"
    exit 1
}

# ============================================================
# 6. 配置 VC++ 运行时库
# ============================================================
Write-Step '配置 VC++ 运行时库'
$dlls = @('vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll', 'msvcp140_1.dll', 'msvcp140_2.dll', 'concrt140.dll')
$dllCopied = 0
foreach ($dll in $dlls) {
    # 优先从已有的 C:\edr-test 目录复制
    $src = "C:\edr-test\$dll"
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination "$InstallRoot\$dll" -Force
        $dllCopied++
    }
    # 其次尝试从系统目录复制
    if (-not (Test-Path "$InstallRoot\$dll")) {
        $sysSrc = "$env:SystemRoot\System32\$dll"
        if (Test-Path -LiteralPath $sysSrc) {
            Copy-Item -LiteralPath $sysSrc -Destination "$InstallRoot\$dll" -Force
            $dllCopied++
        }
    }
}
if ($dllCopied -gt 0) {
    Write-Ok "已复制 $dllCopied 个运行时 DLL"
} else {
    Write-Host '    [WARN] 未找到 VC++ 运行时 DLL，EDR 可能无法启动' -ForegroundColor Yellow
}

# ============================================================
# 7. 写入配置文件
# ============================================================
Write-Step '写入 EDR 配置文件'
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
[System.IO.File]::WriteAllText("$ConfigDir\edr.config.json", $configJson, [System.Text.UTF8Encoding]::new($false))
Write-Ok 'edr.config.json 已写入'

# ============================================================
# 8. 卸载旧服务并安装新服务
# ============================================================
Write-Step '安装 Windows 服务'

# 先尝试卸载旧服务
$uninstallOutput = & "$InstallRoot\edr.exe" --uninstall-service 2>&1
if ($LASTEXITCODE -eq 0) {
    Write-Ok '旧服务已卸载'
    Start-Sleep -Seconds 2
}

# 安装新服务
Write-Host '    执行服务安装...' -ForegroundColor Cyan
$installOutput = & "$InstallRoot\edr.exe" --install-service `
    --config "$ConfigDir\edr.config.json" `
    --rules "$RulesDir\rules.json" 2>&1
$installExitCode = $LASTEXITCODE

if ($installOutput) {
    $installOutput | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
}

if ($installExitCode -ne 0) {
    Write-Err "服务安装失败 (exit code: $installExitCode)"
    exit 1
}
Write-Ok '服务注册成功'

# ============================================================
# 9. 启动服务
# ============================================================
Write-Step '启动 EDR 服务'
try {
    Start-Service -Name $ServiceName -ErrorAction Stop
    Write-Ok '服务启动命令已发送'
} catch {
    Write-Err "服务启动失败: $_"
    # 尝试查看服务状态
    $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    if ($svc) {
        Write-Host "    服务状态: $($svc.State), 启动类型: $($svc.StartMode)" -ForegroundColor Yellow
    }
}
Start-Sleep -Seconds 5

# ============================================================
# 10. 验证服务状态
# ============================================================
Write-Step '验证服务状态'
$svcObj = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
if (-not $svcObj) {
    Write-Err '服务未找到！'
    exit 1
}

Write-Host "    服务名称:     $($svcObj.Name)" -ForegroundColor White
Write-Host "    显示名称:     $($svcObj.DisplayName)" -ForegroundColor White
Write-Host "    启动类型:     $($svcObj.StartMode)" -ForegroundColor $(if ($svcObj.StartMode -eq 'Auto') { 'Green' } else { 'Yellow' })
Write-Host "    运行账户:     $($svcObj.StartName)" -ForegroundColor White
Write-Host "    当前状态:     $($svcObj.State)" -ForegroundColor $(if ($svcObj.State -eq 'Running') { 'Green' } else { 'Yellow' })
Write-Host "    进程 ID:      $($svcObj.ProcessId)" -ForegroundColor White
Write-Host "    可执行路径:   $($svcObj.PathName)" -ForegroundColor White

$canStartBeforeLogin = ($svcObj.StartMode -eq 'Auto' -and $svcObj.StartName -eq 'LocalSystem')
Write-Host ""
if ($canStartBeforeLogin) {
    Write-Host '    *** 服务配置为自动启动 (LocalSystem)，可在开机未登录时自动运行 ***' -ForegroundColor Green
} else {
    Write-Host '    [WARN] 服务可能无法在开机未登录时自动启动' -ForegroundColor Yellow
    if ($svcObj.StartMode -ne 'Auto') {
        Write-Host '    修复: sc config edr start= auto' -ForegroundColor Yellow
    }
    if ($svcObj.StartName -ne 'LocalSystem') {
        Write-Host '    修复: sc config edr obj= LocalSystem' -ForegroundColor Yellow
    }
}

# ============================================================
# 11. 检查告警文件
# ============================================================
Write-Step '检查 EDR 运行状态'
Start-Sleep -Seconds 3
$alertsPath = "$InstallRoot\alerts.jsonl"
if (Test-Path -LiteralPath $alertsPath) {
    $alertCount = (Get-Content -LiteralPath $alertsPath -ErrorAction SilentlyContinue | Measure-Object -Line).Lines
    Write-Ok "告警文件存在，已有 $alertCount 条记录"
} else {
    Write-Host '    告警文件尚未生成（正常，EDR 刚启动）' -ForegroundColor DarkGray
}

# 检查 EDR 进程
$edrProc = Get-Process -Name edr -ErrorAction SilentlyContinue
if ($edrProc) {
    Write-Ok "EDR 进程运行中 (PID: $($edrProc.Id))"
} else {
    Write-Err 'EDR 进程未运行！'
    Write-Host '    请查看事件查看器或 C:\edr\logs 目录获取更多信息' -ForegroundColor Yellow
}

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host '  EDR 服务安装完成！' -ForegroundColor Green
Write-Host '========================================' -ForegroundColor Cyan
Write-Host ''
Write-Host '常用命令:' -ForegroundColor White
Write-Host '  查看服务状态:  Get-Service edr' -ForegroundColor DarkGray
Write-Host '  停止服务:      Stop-Service edr' -ForegroundColor DarkGray
Write-Host '  启动服务:      Start-Service edr' -ForegroundColor DarkGray
Write-Host '  卸载服务:      C:\edr\edr.exe --uninstall-service' -ForegroundColor DarkGray
Write-Host '  查看告警:      Get-Content C:\edr\alerts.jsonl -Tail 20' -ForegroundColor DarkGray
Write-Host ''
