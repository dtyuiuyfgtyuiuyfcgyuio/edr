param([Parameter(Mandatory=$true)][string]$PayloadDir)
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot '..\packaging\windows\setup.ps1'
. $scriptPath
function Assert($condition, [string]$message) {
    if (-not $condition) { throw $message }
}
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('edr-install-test-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $testRoot | Out-Null
try {
    $app = (Resolve-Path -LiteralPath $PayloadDir).Path
    $data = Join-Path $testRoot 'data with spaces'
    Initialize-EdrInstallation -ApplicationDir $app -StateDir $data -WithConsole $true -WithDriver $false -Staging $true
    $config = Get-Content -LiteralPath (Join-Path $data 'config\edr.config.json') -Raw | ConvertFrom-Json
    $keysPath = Join-Path $data 'console-keys.json'
    $keys = Get-Content -LiteralPath $keysPath -Raw | ConvertFrom-Json
    Assert (-not $config.enable_driver_collector) 'Driver must be disabled when not selected'
    Assert (-not $config.enable_imonitor) 'Unavailable iMonitor must be disabled'
    Assert (-not $config.auto_response.enable -and -not $config.response_channel.enable) 'Destructive response must remain disabled'
    Assert ($config.reporter.api_key -eq $keys.ingest) 'Agent and console ingestion credentials must agree'
    Assert (@($keys.ingest,$keys.read,$keys.admin | Sort-Object -Unique).Count -eq 3) 'Roles must use different keys'
    Assert ($keys.read -match '^[0-9a-f]{64}$') 'Keys must contain 256 bits of cryptographic randomness'
    Assert ($config.rules_path -eq (Join-Path $app 'rules\rules.json')) 'Rules path must be absolute and support spaces'
    Assert ($config.correlation.incident_path -eq (Join-Path $data 'console\incidents.jsonl')) 'Native incidents and console readback must share one ledger'
    $before = (Get-FileHash -LiteralPath $keysPath).Hash
    $config.redact = $false
    [IO.File]::WriteAllText((Join-Path $data 'config\edr.config.json'), ($config | ConvertTo-Json -Depth 32))
    Initialize-EdrInstallation -ApplicationDir $app -StateDir $data -WithConsole $true -WithDriver $false -Staging $true
    Assert ((Get-FileHash -LiteralPath $keysPath).Hash -eq $before) 'Repair must preserve credentials'
    $repaired = Get-Content -LiteralPath (Join-Path $data 'config\edr.config.json') -Raw | ConvertFrom-Json
    Assert (-not $repaired.redact) 'Repair must preserve user configuration'
    $minimalData = Join-Path $testRoot 'minimal'
    Initialize-EdrInstallation $app $minimalData $false $false $true
    $minimalConfig = Join-Path $minimalData 'config\edr.config.json'
    Assert (-not (Get-Content -LiteralPath $minimalConfig -Raw -Encoding UTF8 | ConvertFrom-Json).reporter.enable) 'Agent-only install must not report to an absent console'
    Initialize-EdrInstallation $app $minimalData $true $false $true
    Assert ((Get-Content -LiteralPath $minimalConfig -Raw -Encoding UTF8 | ConvertFrom-Json).reporter.enable) 'Adding console migrates only the required reporter settings'
    $foreign = Join-Path $testRoot 'foreign'
    New-Item -ItemType Directory -Path $foreign | Out-Null
    Set-Content -LiteralPath (Join-Path $foreign 'keep.txt') -Value 'unrelated'
    $rejected = $false
    try { Initialize-EdrInstallation -ApplicationDir $app -StateDir $foreign -WithConsole $false -WithDriver $false -Staging $true }
    catch { $rejected = $true }
    Assert $rejected 'Existing unowned state must not be overwritten'
    Assert ((Get-Content -LiteralPath (Join-Path $foreign 'keep.txt')) -eq 'unrelated') 'Unowned state must be preserved'
    $bad = $false
    try { Assert-EdrLocalPath '\\server\share\edr' } catch { $bad = $true }
    Assert $bad 'UNC installation paths must be refused'
    $driverRejected = $false
    try { Assert-EdrDriverReady -DriverFile (Join-Path $app 'edr.exe') -ExpectedThumbprint ('0' * 40) }
    catch { $driverRejected = $true }
    Assert $driverRejected 'Unsigned or wrong-signer payload must never install as a driver'
    $variantImage = Join-Path $testRoot 'driver-fixture.sys'
    $variantManifest = Join-Path $testRoot 'driver-fixture.json'
    Set-Content -LiteralPath $variantImage -Value 'test bytes only' -Encoding ASCII
    $variantHash = (Get-FileHash -LiteralPath $variantImage -Algorithm SHA256).Hash
    foreach ($variant in @('NONE','WFP','MINIFILTER','ALL')) {
        Write-EdrJson $variantManifest @{driver_variant=$variant;files=@(@{path='driver/edrdrv.sys';sha256=$variantHash})}
        $contract = Get-EdrDriverContract $app $variantImage $variantManifest
        $filter = $variant -in @('MINIFILTER','ALL')
        Assert ($contract.Variant -eq $variant -and $contract.IsFilter -eq $filter) 'Installer did not retain the manifest variant'
        Assert ($contract.TypeValue -eq $(if ($filter) { 2 } else { 1 })) 'Driver SCM type did not follow the variant'
        Assert ((@($contract.Dependencies) -join '/') -eq $(if ($filter) { 'FltMgr' } else { '' })) 'Driver dependencies did not follow the variant'
    }
    $script:fixtureDriverContract = $contract
    Add-Content -LiteralPath $variantImage -Value 'changed'
    $tampered = $false
    try { $null = Get-EdrDriverContract $app $variantImage $variantManifest } catch { $tampered = $true }
    Assert $tampered 'A driver image with a stale manifest was accepted'
    function Get-CimInstance { param($ClassName,$Filter) return [pscustomobject]@{PathName=$script:fakeServicePath} }
    $script:fakeServicePath = '"C:\foreign\edr.exe" --service'
    $foreignRejected = $false
    try { $null = Get-EdrOwnedService 'edr' (Join-Path $app 'edr.exe') } catch { $foreignRejected = $true }
    Assert $foreignRejected 'An unrelated service with the same name must be refused'
    $script:fakeServicePath = '\??\' + (Join-Path $app 'driver\edrdrv.sys')
    Assert ($null -ne (Get-EdrOwnedService 'edrdrv' (Join-Path $app 'driver\edrdrv.sys'))) 'Kernel service ownership must recognize native path prefixes'
    function Test-EdrConsoleOwnershipBeforeStop {
        function Get-EdrOwnedService { return [pscustomobject]@{State='Running'} }
        function Get-ScheduledTask {
            return [pscustomobject]@{State='Running';Actions=@([pscustomobject]@{Execute='C:\foreign\node.exe';Arguments=''})}
        }
        function Stop-Service { throw 'A service stop was attempted before validating ownership' }
        $reason = $null
        try { Stop-EdrOwnedComponents $app $data } catch { $reason = $_.Exception.Message }
        Assert ($reason -eq 'Refusing to change an unrelated console task.') 'Task ownership must be checked before stopping EDR services'
    }
    Test-EdrConsoleOwnershipBeforeStop
    & {
        $AppDir = $app; $DataDir = $data; $Action = 'Preflight'
        $StageOnly = $false; $Driver = $true; $Console = $true
        $states = @{edr='Running'; 'EDR-Guard'='Running'; edrdrv='Running'}
        $restartOrder = [Collections.Generic.List[string]]::new()
        function Assert-EdrSystemDestination { }
        function Assert-EdrDriverReady { }
        function Assert-EdrDriverServiceContract { }
        function Get-EdrDriverContract { return $script:fixtureDriverContract }
        function Get-EdrOwnedConsoleTask { return $null }
        function Get-EdrOwnedService { param($Name) [pscustomobject]@{State=$states[$Name]} }
        function Stop-Service { param($Name) $states[$Name] = 'Stopped' }
        function Get-Service { [pscustomobject]@{} | Add-Member ScriptMethod WaitForStatus { } -PassThru }
        function Stop-EdrOwnedDriver { throw 'Injected driver stop failure' }
        function Start-Service { param($Name) $restartOrder.Add($Name); $states[$Name] = 'Running' }
        $failure = $null
        try { Invoke-EdrSetupCore } catch { $failure = $_.Exception.Message }
        Assert ($failure -like '*Injected driver stop failure*') 'Driver stop failure must reach the installer'
        Assert (($restartOrder -join ',') -eq 'edr,EDR-Guard') 'Rollback must restart the original agent and then its guard'
        Assert ($states.edr -eq 'Running' -and $states.'EDR-Guard' -eq 'Running') 'Driver stop failure left the installed agent offline'
    }
    # Exercise the actual transaction with every system mutation replaced by a local fake.
    function Initialize-EdrInstallation { }
    function Assert-EdrDriverReady { }
    function Get-EdrDriverContract { return $script:fixtureDriverContract }
    function New-Item { }
    function New-ItemProperty { }
    function Get-ItemProperty {
        param($LiteralPath,$Name)
        if ($LiteralPath -like '*Services\edrdrv') { return [pscustomobject]@{Start=$script:fakeDriverStartValue;Type=2;DependOnService=@('FltMgr')} }
        return [pscustomobject]@{DependOnService=@('existing','edrdrv');DependOnGroup=@('Group')}
    }
    function Get-EdrOwnedService {
        param($Name,$ExpectedExe)
        if ($Name -eq 'edr' -or ($Name -eq 'edrdrv' -and $script:fakeDriverCreated) -or ($Name -eq 'EDR-Guard' -and $script:fakeGuardCreated)) { return [pscustomobject]@{State='Stopped'} }
        return $null
    }
    function Start-Service { throw 'Injected service start failure' }
    function Get-ScheduledTask { return $null }
    function Install-EdrGuardService { $script:fakeGuardCreated = $true }
    function Remove-EdrGuardService { $script:fakeGuardCreated = $false }
    function Configure-EdrRecoveryPolicy {
        $script:fakeRecoveryCalls++
        if ($script:fakeRecoveryFail) { throw 'Injected recovery configuration failure' }
    }
    $script:fakeDriverCreated = $false
    $script:fakeDriverStartValue = 3
    $script:fakeDriverStartMode = $null
    $script:fakeDriverCreateMode = $null
    $script:fakeDriverStartWrites = @()
    $script:fakeGuardCreated = $false
    $script:fakeRecoveryCalls = 0
    $script:fakeRecoveryFail = $true
    $script:fakeDependencies = @('existing','edrdrv','+Group')
    $script:fakeDependencyWrites = @()
    function Invoke-EdrSc {
        param([string[]]$Arguments)
        if ($Arguments[0] -eq 'create') {
            $script:fakeDriverCreated = $true
            $script:fakeDriverStartMode = $Arguments[5]
            $script:fakeDriverCreateMode = $Arguments[5]
        }
        if ($Arguments[0] -eq 'delete') {
            $script:fakeDriverCreated = $false
            $script:fakeDriverStartMode = $null
        }
        if ($Arguments[0] -eq 'config' -and $Arguments[1] -eq 'edrdrv' -and $Arguments[2] -eq 'start=') {
            $script:fakeDriverStartMode = $Arguments[3]
            $script:fakeDriverStartWrites += $Arguments[3]
        }
        if ($Arguments[0] -eq 'config' -and $Arguments[1] -eq 'edr') {
            $script:fakeDependencies = if ($Arguments[3] -eq '/') { @() } else { $Arguments[3].Split('/') }
            $script:fakeDependencyWrites += ,@($script:fakeDependencies)
        }
    }
    $AppDir = Join-Path $env:ProgramFiles 'EDR Installer Unit Fixture'
    $DataDir = $data
    $Action = 'Install'; $StageOnly = $false; $Driver = $true; $Console = $false; $StartServices = $false
    $failedAsExpected = $false
    try { Invoke-EdrSetupCore } catch { $failedAsExpected = $_.Exception.Message -like '*Injected recovery configuration failure*edrdrv service dependency was restored*' }
    Assert $failedAsExpected 'A recovery policy failure must remain visible'
    Assert (($script:fakeDependencies -join '/') -eq 'existing/edrdrv/+Group') 'Recovery setup failure must restore the previous dependency list'
    Assert (@($script:fakeDependencyWrites[0] | Where-Object { $_ -ieq 'edrdrv' }).Count -eq 0) 'Installing the optional driver must never add an edrdrv dependency'
    Assert (@($script:fakeDependencyWrites[0] | Where-Object { $_ -ieq 'existing' }).Count -eq 1 -and @($script:fakeDependencyWrites[0] | Where-Object { $_ -eq '+Group' }).Count -eq 1) 'Removing edrdrv must preserve other service and group dependencies'
    Assert (-not $script:fakeGuardCreated -and -not $script:fakeDriverCreated) 'Recovery setup failure must roll back newly created services'
    Assert ($script:fakeDriverCreateMode -eq 'system') 'A newly installed optional driver must have an independent system-start path'
    Assert ($script:fakeRecoveryCalls -eq 1) 'Recovery policy configuration must run for an existing service upgrade'
    $script:fakeRecoveryFail = $false
    $StartServices = $true
    $script:fakeRecoveryCalls = 0
    $failedAsExpected = $false
    try { Invoke-EdrSetupCore } catch { $failedAsExpected = $_.Exception.Message -like '*Injected service start failure*' }
    Assert $failedAsExpected 'The simulated integration failure must remain visible'
    Assert (-not $script:fakeGuardCreated) 'A guard created by the failed transaction must be removed'
    Assert (-not $script:fakeDriverCreated) 'A driver created by the failed transaction must be removed'
    Assert (($script:fakeDependencies -join '/') -eq 'existing/edrdrv/+Group') 'Failure must restore the previous agent dependencies before driver deletion'
    Assert ($script:fakeRecoveryCalls -eq 0) 'A failed service start must not change existing recovery policies'
    function Get-ItemProperty {
        param($LiteralPath,$Name)
        if ($LiteralPath -like '*Services\edrdrv') { return [pscustomobject]@{Start=$script:fakeDriverStartValue;Type=2;DependOnService=@('FltMgr')} }
        return [pscustomobject]@{}
    }
    $script:fakeDependencies = @()
    $script:fakeDependencyWrites = @()
    $failedAsExpected = $false
    try { Invoke-EdrSetupCore } catch { $failedAsExpected = $_.Exception.Message -like '*Injected service start failure*' }
    Assert $failedAsExpected 'Dependency-free rollback must retain the original failure'
    Assert (-not $script:fakeDriverCreated -and @($script:fakeDependencies).Count -eq 0) 'Rollback must clear dependencies when the original agent had none'
    Assert ($script:fakeRecoveryCalls -eq 0) 'Dependency-free startup failure must not change recovery policies'
    Assert ($script:fakeDependencyWrites.Count -eq 0) 'A dependency-free service must not be rewritten'
    $script:fakeDriverCreated = $true
    $script:fakeDriverStartValue = 3
    $script:fakeDriverStartMode = 'demand'
    $script:fakeDriverStartWrites = @()
    $script:fakeRecoveryCalls = 0
    $script:fakeDependencyWrites = @()
    $script:fakeDependencies = @('existing','edrdrv','+Group')
    function Get-ItemProperty {
        param($LiteralPath,$Name)
        if ($LiteralPath -like '*Services\edrdrv') { return [pscustomobject]@{Start=$script:fakeDriverStartValue;Type=2;DependOnService=@('FltMgr')} }
        return [pscustomobject]@{DependOnService=@('existing','edrdrv');DependOnGroup=@('Group')}
    }
    $failedAsExpected = $false
    try { Invoke-EdrSetupCore } catch { $failedAsExpected = $_.Exception.Message -like '*Injected service start failure*' }
    Assert $failedAsExpected 'The existing-driver upgrade fixture must reach the injected start failure'
    Assert ($script:fakeDriverStartMode -eq 'demand') 'A failed upgrade must restore the existing driver start mode'
    Assert (($script:fakeDriverStartWrites -join '/') -eq 'system/demand') 'An existing demand-start driver must be upgraded to system-start and restored on rollback'
    Assert ($script:fakeDriverCreated) 'A failed upgrade must preserve an existing driver service'
    Write-Output 'PASS installer configuration, repair, ownership, role keys, path, driver rejection and transaction rollback'
} finally {
    $resolved = [IO.Path]::GetFullPath($testRoot)
    if (-not $resolved.StartsWith([IO.Path]::GetFullPath([IO.Path]::GetTempPath()), [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe fixture cleanup path' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
