$ErrorActionPreference = "Stop"
$log = "C:\Users\111\edr\vm_results\admin_test_out.txt"
function L($s){ Add-Content -Path $log -Value $s }
L("=== admin test $(Get-Date) ===")
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    L("NAME=$($id.Name)")
    L("IsAdmin=$($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))")
    $tmp = "C:\Users\111\edr\vm_results\admin_test.vhdx"
    if (Test-Path $tmp) { Remove-Item $tmp -Force }
    New-VHD -Path $tmp -SizeBytes 10MB -Dynamic | Out-Null
    L("New-VHD OK")
    Mount-VHD -Path $tmp
    L("Mount-VHD OK")
    Dismount-VHD -Path $tmp
    L("Dismount-VHD OK")
    L("RESULT=ADMIN_CONFIRMED")
} catch {
    L("ERROR=$($_.Exception.Message)")
    L("RESULT=NOT_ADMIN")
}
