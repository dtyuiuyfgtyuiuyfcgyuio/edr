# edr_driver_build.ps1 - compile+link all four EDR driver variants.
# Usage: powershell -ExecutionPolicy Bypass -File edr_driver_build.ps1 [-Variant none|minifilter|wfp|all]
param([string]$Variant = "all")

$ErrorActionPreference = "Stop"
$kits = 'C:\Program Files (x86)\Windows Kits\10'
$ver = '10.0.26100.0'
$km = "$kits\Include\$ver\km"
$crt = "$kits\Include\$ver\km\crt"
$um = "$kits\Include\$ver\um"
$sh = "$kits\Include\$ver\shared"
$sh2 = "$kits\Include\10.0.28000.0\shared"
$libx64 = "$kits\Lib\$ver\km\x64"
$common = 'C:\Users\111\edr\common'
$drv = 'C:\Users\111\edr\driver'
function Find-MsvcTool {
    param([string]$Exe)
    # 注意：-Path 含通配时返回的是匹配的叶子项本身，-Filter 会作用于叶子名；
    # 因此把目标文件名直接并入通配路径，而不是用 -Filter。
    # 1) vswhere（与 scripts/ci_windows.ps1 一致）
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($vs) {
            $hit = Get-ChildItem -Path (Join-Path $vs "VC\Tools\MSVC\*\bin\Hostx64\x64\$Exe") -ErrorAction SilentlyContinue |
                Sort-Object FullName -Descending | Select-Object -First 1
            if ($hit) { return $hit.FullName }
        }
    }
    # 2) 标准 BuildTools / MSVC 安装路径（C: 优先，保留 D: 兼容旧机）
    $roots = @(
        'C:\Program Files (x86)\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x64',
        'C:\Program Files\Microsoft Visual Studio\2022\*\VC\Tools\MSVC\*\bin\Hostx64\x64',
        'D:\*\VC\Tools\MSVC\*\bin\Hostx64\x64'
    )
    foreach ($root in $roots) {
        $hit = Get-ChildItem -Path "$root\$Exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    throw "MSVC toolchain not found: $Exe (tried vswhere + standard install roots)"
}
$cl = Find-MsvcTool 'cl.exe'
$link = Find-MsvcTool 'link.exe'
$out = "$env:TEMP\edr_build"
New-Item -ItemType Directory -Path $out -Force | Out-Null

$files = @('device.c','driver_entry.c','event_queue.c','ioctl.c','policy.c',
           'proc_notify.c','reg_notify.c','thread_notify.c','image_notify.c',
           'ob_notify.c','kill_process.c',
           'wfp_skeleton.c','minifilter_skeleton.c')

$baseInc = @("/I$km", "/I$crt", "/I$um", "/I$sh", "/I$sh2", "/I$common", "/I$drv")
$baseCf = @('/nologo','/c','/kernel','/W4','/GS-','/sdl-','/D_KERNEL_MODE',
            '/DPOOL_NX_OPTIN=1','/D_AMD64_','/D_WIN32_WINNT=0x0A00','/DWINVER=0x0A00',
            '/DNTDDI_VERSION=0x0A00000B')
$baseLf = @('/NOLOGO','/DRIVER','/INTEGRITYCHECK','/SUBSYSTEM:NATIVE','/ENTRY:DriverEntry',
            '/NODEFAULTLIB','/MANIFEST:NO','/MACHINE:X64')

$variants = @{
    none = @{ mf = 0; wfp = 0; libs = @('ntoskrnl.lib','hal.lib','wdmsec.lib','BufferOverflowK.lib') }
    minifilter = @{ mf = 1; wfp = 0; libs = @('ntoskrnl.lib','hal.lib','wdmsec.lib','BufferOverflowK.lib','fltMgr.lib') }
    wfp = @{ mf = 0; wfp = 1; libs = @('ntoskrnl.lib','hal.lib','wdmsec.lib','BufferOverflowK.lib','fwpkclnt.lib') }
    all = @{ mf = 1; wfp = 1; libs = @('ntoskrnl.lib','hal.lib','wdmsec.lib','BufferOverflowK.lib','fltMgr.lib','fwpkclnt.lib') }
}

$selected = if ($Variant -eq "all") { $variants.Keys } else { @($Variant.ToLower()) }

foreach ($v in $selected) {
    $cfg = $variants[$v]
    $defs = @("/DEDR_ENABLE_MINIFILTER=$($cfg.mf)", "/DEDR_ENABLE_WFP=$($cfg.wfp)",
              "/DEDR_ENABLE_THREAD=1", "/DEDR_ENABLE_IMAGE_LOAD=1")
    $objs = @()
    foreach ($f in $files) {
        $obj = "$out\$($f -replace '\.c$','')_$v.obj"
        Write-Host "cl $v : $f"
        & $cl @($baseCf) @defs @($baseInc) "/Fo$obj" "$drv\$f" 2>&1 | ForEach-Object { Write-Host "    $_" }
        if ($LASTEXITCODE -ne 0) { throw "compile failed: $f ($v)" }
        $objs += $obj
    }
    $sys = "$out\edr_$v.sys"
    Write-Host "link $v"
    & $link @($baseLf) "/LIBPATH:$libx64" @($cfg.libs) "/OUT:$sys" @objs 2>&1 | ForEach-Object { Write-Host "    $_" }
    if ($LASTEXITCODE -ne 0) { throw "link failed: $v" }
    $size = (Get-Item $sys).Length
    Write-Host "OK $v : $sys ($size bytes)"
}
