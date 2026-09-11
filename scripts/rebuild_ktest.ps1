$log = "C:\Users\111\edr\vm_results\rebuild2.txt"
"=== rebuild @ $(Get-Date) ===" | Set-Content $log
$exe = "C:\Users\111\edr\vm_results\edr_ktest.exe"
$obj = "C:\Users\111\edr\vm_results\edr_ktest.obj"
try { if (Test-Path $exe) { Remove-Item $exe -Force; "deleted exe" | Add-Content $log } else { "exe absent" | Add-Content $log } } catch { "del exe err: $_" | Add-Content $log }
try { if (Test-Path $obj) { Remove-Item $obj -Force; "deleted obj" | Add-Content $log } else { "obj absent" | Add-Content $log } } catch { "del obj err: $_" | Add-Content $log }
"advapi32.lib: $(Test-Path 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.22621.0\um\x64\advapi32.lib')" | Add-Content $log
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Users\111\edr\scripts\build_ktest_host.ps1" 2>&1 | ForEach-Object { $_ | Add-Content $log }
"after: exe exists=$(Test-Path $exe) size=$(if(Test-Path $exe){(Get-Item $exe).Length}else{'-'})" | Add-Content $log
Get-Content $log