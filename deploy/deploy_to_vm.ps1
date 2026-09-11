param(
    [Parameter(Mandatory=$true)]
    [string]$VmName = "EdrControl Clean Lab",
    [switch]$EnableTestSigning,
    [switch]$InstallFallbackDriver,
    [string]$DriverSource = "",
    [string]$IMonitorRuntimeDir = ""
)

$src = "C:\Users\111\edr"
$dst = "C:\edr"

Write-Host "[1/5] Checking VM state..."
$vm = Get-VM -Name $VmName -ErrorAction SilentlyContinue
if (-not $vm) {
    Write-Error "VM '$VmName' not found"
    exit 1
}

if ($vm.State -ne "Running") {
    Write-Host "VM is $($vm.State), starting..."
    Start-VM -Name $VmName
    do {
        Start-Sleep -Seconds 2
        $vm = Get-VM -Name $VmName
    } while ($vm.State -ne "Running")
    Write-Host "VM started, waiting for boot (60s)..."
    Start-Sleep -Seconds 60
}

Write-Host "[2/5] Creating runtime directories..."
Invoke-Command -VMName $VmName -ScriptBlock {
    New-Item -ItemType Directory -Path C:\edr\config -Force | Out-Null
    New-Item -ItemType Directory -Path C:\edr\rules -Force | Out-Null
}

Write-Host "[3/5] Copying runtime files..."
$files = @(
    @{ Source = "build\Release\edr.exe"; Destination = "C:\edr\edr.exe" },
    @{ Source = "rules\rules.json"; Destination = "C:\edr\rules\rules.json" },
    @{ Source = "rules\silverfox_ioc.v2.json"; Destination = "C:\edr\rules\silverfox_ioc.v2.json" },
    @{ Source = "rules\silverfox_ioc.json"; Destination = "C:\edr\rules\silverfox_ioc.json" },
    @{ Source = "config\edr.config.json"; Destination = "C:\edr\config\edr.config.json" }
)
foreach ($f in $files) {
    $srcPath = Join-Path $src $f.Source
    $dstPath = $f.Destination
    if (-not (Test-Path -LiteralPath $srcPath)) {
        throw "Required deployment artifact not found: $srcPath"
    }
    Write-Host "  Copying $($f.Source) -> $VmName`:$dstPath"
    Copy-VMFile -Name $VmName -SourcePath $srcPath -DestinationPath $dstPath -CreateFullPath -FileSource Host -Force
}

if ($IMonitorRuntimeDir) {
    foreach ($name in @("iMonitor64.dll", "iMonitor64.sys")) {
        $runtimePath = Join-Path $IMonitorRuntimeDir $name
        if (-not (Test-Path -LiteralPath $runtimePath)) {
            throw "iMonitor runtime artifact not found: $runtimePath"
        }
        if ($name -eq "iMonitor64.sys") {
            $signature = Get-AuthenticodeSignature -LiteralPath $runtimePath
            if ($signature.Status -ne "Valid") {
                throw "iMonitor driver must have a valid Authenticode signature; status: $($signature.Status)"
            }
        }
        Copy-VMFile -Name $VmName -SourcePath $runtimePath -DestinationPath "C:\edr\$name" -CreateFullPath -FileSource Host -Force
    }
}

if ($EnableTestSigning) {
    Write-Host "[4/5] Enabling test signing and restarting the lab VM..."
    Invoke-Command -VMName $VmName -ScriptBlock {
        bcdedit /set testsigning on
        if ($LASTEXITCODE -ne 0) { throw "bcdedit failed: $LASTEXITCODE" }
    }
    Restart-VM -Name $VmName -Force
    Start-Sleep -Seconds 10
    do {
        Start-Sleep -Seconds 5
        $vm = Get-VM -Name $VmName
    } while ($vm.State -ne "Running")
    Write-Host "VM rebooted, waiting for logon (90s)..."
    Start-Sleep -Seconds 90
} else {
    Write-Host "[4/5] Test signing unchanged (use -EnableTestSigning only in a disposable lab VM)."
}

if ($InstallFallbackDriver) {
    if ($DriverSource) {
        $driverPath = $DriverSource
    } else {
        $driverPath = Join-Path $env:TEMP "edr_build\edr_wfp.sys"
    }
    if (-not (Test-Path -LiteralPath $driverPath)) {
        throw "Fallback driver artifact not found: $driverPath"
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $driverPath
    if ($signature.Status -ne "Valid") {
        throw "Fallback driver must have a valid Authenticode signature; status: $($signature.Status)"
    }
    Copy-VMFile -Name $VmName -SourcePath $driverPath -DestinationPath "C:\edr\edrdrv.sys" -CreateFullPath -FileSource Host -Force
    Write-Host "[5/5] Installing the fallback driver..."
    Invoke-Command -VMName $VmName -ScriptBlock {
        sc.exe create edrdrv type= kernel binPath= C:\edr\edrdrv.sys
        if ($LASTEXITCODE -ne 0) { throw "sc.exe create edrdrv failed: $LASTEXITCODE" }
        sc.exe start edrdrv
        if ($LASTEXITCODE -ne 0) { throw "sc.exe start edrdrv failed: $LASTEXITCODE" }
        sc.exe query edrdrv
        if ($LASTEXITCODE -ne 0) { throw "sc.exe query edrdrv failed: $LASTEXITCODE" }
    }
} else {
    Write-Host "[5/5] Fallback driver not installed."
}

Write-Host "========================================="
Write-Host "Deployment complete. Run in the VM:"
Write-Host "  Invoke-Command -VMName '$VmName' -ScriptBlock { Set-Location C:\edr; .\edr.exe --console }"
Write-Host "Or run directly inside the VM:"
Write-Host "  Set-Location C:\edr; .\edr.exe --console"
Write-Host "========================================="
