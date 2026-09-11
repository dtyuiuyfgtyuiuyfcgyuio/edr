$ErrorActionPreference = "Stop"
$SharePath = "\\vboxsvr\edr_share"
$InstallRoot = "C:\edr"

Write-Host "=== EDR 服务安装脚本 ===" -ForegroundColor Cyan

# 1. 挂载共享文件夹
Write-Host "[1/7] 挂载共享文件夹..."
if (-not (Test-Path $SharePath)) {
    net use Z: $SharePath /persistent:no 2>&1 | Out-Null
    $SharePath = "Z:\"
}
if (-not (Test-Path $SharePath)) {
    Write-Host "FAIL: 无法访问共享文件夹" -ForegroundColor Red
    exit 1
}
Write-Host "OK: 共享文件夹可用" -ForegroundColor Green

# 2. 创建目录
Write-Host "[2/7] 创建目录..."
"$InstallRoot","$InstallRoot\config","$InstallRoot\rules","$InstallRoot\logs" | ForEach-Object {
    New-Item -ItemType Directory -Path $_ -Force | Out-Null
}

# 3. 停止旧服务
Write-Host "[3/7] 清理旧版本..."
$s = Get-Service -Name edr -ErrorAction SilentlyContinue
if ($s) { Stop-Service edr -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
$p = Get-Process -Name edr -ErrorAction SilentlyContinue
if ($p) { Stop-Process -Name edr -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }

# 4. 复制文件
Write-Host "[4/7] 复制 EDR 文件..."
$src = "$SharePath\build-integrated\edr.exe"
if (-not (Test-Path $src)) { $src = "$SharePath\build-phaseBC\edr.exe" }
if (-not (Test-Path $src)) { $src = "$SharePath\build-phaseA-fix\edr.exe" }
if (-not (Test-Path $src)) { Write-Host "FAIL: 未找到 edr.exe" -ForegroundColor Red; exit 1 }
Copy-Item $src "$InstallRoot\edr.exe" -Force
Write-Host "OK: edr.exe 已复制" -ForegroundColor Green

# 复制 rules.json
$rs = "$SharePath\rules\rules.json"
if (Test-Path $rs) { Copy-Item $rs "$InstallRoot\rules\rules.json" -Force } else { "[]" | Out-File "$InstallRoot\rules\rules.json" -Encoding utf8 }
foreach ($name in @("silverfox_ioc.v2.json", "silverfox_ioc.json")) {
    $iocSrc = "$SharePath\rules\$name"
    if (Test-Path $iocSrc) { Copy-Item $iocSrc "$InstallRoot\rules\$name" -Force } else { Write-Host "WARN: $name 不存在，继续安装" -ForegroundColor Yellow }
}

# 5. 复制 VC++ DLL
Write-Host "[5/7] 复制运行时 DLL..."
$dlls = @("vcruntime140.dll","vcruntime140_1.dll","msvcp140.dll","msvcp140_1.dll","msvcp140_2.dll","concrt140.dll")
$cnt = 0
foreach ($dll in $dlls) {
    $dllSrc = "$SharePath\build-integrated\$dll"
    if (Test-Path $dllSrc) { Copy-Item $dllSrc "$InstallRoot\$dll" -Force; $cnt++ }
    elseif (Test-Path "C:\edr-test\$dll") { Copy-Item "C:\edr-test\$dll" "$InstallRoot\$dll" -Force; $cnt++ }
    elseif (Test-Path "$env:SystemRoot\System32\$dll") { Copy-Item "$env:SystemRoot\System32\$dll" "$InstallRoot\$dll" -Force; $cnt++ }
}
Write-Host "OK: 已复制 $cnt 个 DLL" -ForegroundColor Green

# 6. 写入配置
Write-Host "[6/7] 写入配置文件..."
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
Write-Host "OK: 配置文件已写入" -ForegroundColor Green

# 7. 安装服务
Write-Host "[7/7] 安装 Windows 服务..."
& "$InstallRoot\edr.exe" --uninstall-service 2>&1 | Out-Null
Start-Sleep 2
$output = & "$InstallRoot\edr.exe" --install-service --config "$InstallRoot\config\edr.config.json" --rules "$InstallRoot\rules\rules.json" 2>&1
$exitCode = $LASTEXITCODE
if ($output) { $output | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray } }
if ($exitCode -ne 0) { Write-Host "FAIL: 服务安装失败 (exit code: $exitCode)" -ForegroundColor Red; exit 1 }
Write-Host "OK: 服务注册成功" -ForegroundColor Green

# 启动服务
Start-Service edr -ErrorAction SilentlyContinue
if ((Get-Service edr).Status -eq "Running") { Write-Host "OK: 服务已启动" -ForegroundColor Green }
else { Write-Host "WARN: 服务启动中..." -ForegroundColor Yellow }

# 验证
$svc = Get-CimInstance Win32_Service -Filter "Name='edr'"
Write-Host "`n=== 服务状态 ===" -ForegroundColor Cyan
Write-Host "  名称: $($svc.Name)"
Write-Host "  启动类型: $($svc.StartMode)"
Write-Host "  状态: $($svc.State)"
Write-Host "  账户: $($svc.StartName)"
$preLogin = ($svc.StartMode -eq "Auto" -and $svc.StartName -eq "LocalSystem")
if ($preLogin) { Write-Host "  *** 支持开机未登录自启 ***" -ForegroundColor Green }
else { Write-Host "  WARN: 可能无法在未登录时自启" -ForegroundColor Yellow }

Write-Host "`n=== EDR 安装完成 ===" -ForegroundColor Green
