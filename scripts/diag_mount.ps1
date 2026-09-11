$ErrorActionPreference = "Continue"
$log = "C:\Users\111\edr\vm_results\diag_mount.txt"
"=== diag $(Get-Date) ===" | Out-File $log
$vhdx = "D:\Virtual Machines\111\111_auto.vhdx"
"VHDX exists: $(Test-Path $vhdx)" | Add-Content $log
# already mounted?
$already = Get-Disk | Where-Object { $_.Location -eq $vhdx }
"already mounted disks: $($already.Count)" | Add-Content $log
if ($already) { $already | Format-List Number,Location,OperationalStatus | Out-String | Add-Content $log }
# try mount with explicit error capture
try {
    Mount-VHD -Path $vhdx -ErrorAction Stop
    "Mount-VHD OK" | Add-Content $log
    $d = Get-Disk | Where-Object { $_.Location -eq $vhdx } | Get-Partition | Where-Object { $_.DriveLetter } 
    $d | ForEach-Object { "partition drive=$($_.DriveLetter) type=$($_.Type)" | Add-Content $log }
} catch {
    "Mount-VHD ERROR: $($_.Exception.Message)" | Add-Content $log
    "Inner: $($_.Exception.InnerException.Message)" | Add-Content $log
}
# list all mounted VHDs
"--- all VHD mounts ---" | Add-Content $log
Get-Disk | Where-Object { $_.Location -like "*.vhd*" } | ForEach-Object { "$($_.Number) : $($_.Location) : $($_.OperationalStatus)" | Add-Content $log }
