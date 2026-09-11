# inject_offline.ps1 - inject EDR driver test package + orchestrator into edr2.vhd offline,
# and register a SYSTEM startup scheduled task (no Guest Additions needed) plus a logon Run key.
param([string]$Vhd = "D:\Virtual Machines\edr2\edr2.vhd")
$ErrorActionPreference = "Stop"
$log = "C:\Users\111\edr\vm_results\inject.log"
function L($s){ Add-Content -Path $log -Value $s }
L("=== inject_offline @ $(Get-Date) ===")

# source files
$drvSrc = "C:\Users\111\edr\deploy\vm_package\driver"
$exeSrc = "C:\Users\111\edr\vm_results\edr_ktest.exe"
$runSrc = "C:\Users\111\edr\deploy\vm_package\autotest\run_all.ps1"

# 1) mount
Mount-VHD -Path $Vhd
L("Mount-VHD OK")
$part = Get-Disk | Where-Object { $_.Location -eq $Vhd } | Get-Partition | Where-Object {
    $_.DriveLetter -and (Test-Path "$($_.DriveLetter):\Windows\System32\config\SYSTEM")
} | Select-Object -First 1
$letter = $part.DriveLetter
L("Win letter=$letter")

# 2) create dirs + copy
$guestRoot = "$letter`:\edrvm"
$guestDrv  = "$guestRoot\driver"
$guestKt   = "$guestRoot\ktest"
New-Item -ItemType Directory -Path $guestDrv -Force | Out-Null
New-Item -ItemType Directory -Path $guestKt   -Force | Out-Null
foreach ($f in @('edrdrv.sys','edrdrv.inf','edr_test_signing.cer','install_load_verify.ps1')) {
    Copy-Item "$drvSrc\$f" "$guestDrv\$f" -Force
    L("copied driver: $f")
}
Copy-Item $exeSrc "$guestKt\edr_ktest.exe" -Force; L("copied edr_ktest.exe ($( (Get-Item $exeSrc).Length ) bytes)")
Copy-Item $runSrc "$guestRoot\run_all.ps1" -Force; L("copied run_all.ps1")

# 3) SYSTEM startup scheduled task (runs at boot, no logon/GA needed)
$taskXml = @'
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2026-08-06T00:00:00</Date>
    <Author>SYSTEM</Author>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>SYSTEM</UserId>
      <LogonType>ServiceAccount</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-ExecutionPolicy Bypass -WindowStyle Hidden -File C:\edrvm\run_all.ps1</Arguments>
    </Exec>
  </Actions>
</Task>
'@
$taskDir = "$letter`:\Windows\System32\Tasks"
$taskPath = "$taskDir\EDRAutoTest"
[System.IO.File]::WriteAllText($taskPath, $taskXml, [System.Text.Encoding]::Unicode)
L("wrote scheduled task: $taskPath")
# grant SYSTEM + Administrators read/exec on the task file
$acl = Get-Acl $taskPath
$sysRule = New-Object System.Security.AccessControl.FileSystemAccessRule("SYSTEM","ReadAndExecute","None","None","Allow")
$admRule = New-Object System.Security.AccessControl.FileSystemAccessRule("BUILTIN\Administrators","ReadAndExecute","None","None","Allow")
$acl.AddAccessRule($sysRule); $acl.AddAccessRule($admRule)
Set-Acl -Path $taskPath -AclObject $acl
L("set ACL on task file")

# 4) logon Run key backup (needs admin user + autologon)
reg.exe load HKLM\OFFLINE_SW "$letter`:\Windows\System32\config\SOFTWARE" | Out-Null
L("loaded SOFTWARE hive")
$rk = "HKLM:\OFFLINE_SW\Microsoft\Windows\CurrentVersion\Run"
if (-not (Test-Path $rk)) { New-Item -Path $rk -Force | Out-Null }
Set-ItemProperty -Path $rk -Name "EDRAutoTest" -Value "powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\edrvm\run_all.ps1" -Type String -Force
L("set Run key EDRAutoTest")
reg.exe unload HKLM\OFFLINE_SW | Out-Null
L("unloaded SOFTWARE hive")

# 5) dismount
Dismount-VHD -Path $Vhd
L("Dismount-VHD OK")
L("=== inject_offline done ===")
