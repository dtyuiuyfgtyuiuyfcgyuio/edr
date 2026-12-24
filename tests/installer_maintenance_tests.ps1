$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
. (Join-Path $repo 'packaging/windows/setup.ps1')
function Check($Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('edr-maintenance-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    $AppDir = Join-Path $fixture 'app'
    $DataDir = Join-Path $fixture 'state'
    $StageOnly = $true; $Console = $false; $Driver = $false
    New-Item -ItemType Directory -Path "$AppDir/config",$DataDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $repo 'config/edr.config.json') -Destination "$AppDir/config/edr.config.template.json"
    Initialize-EdrInstallation $AppDir $DataDir $false $false $true
    [IO.File]::WriteAllText("$AppDir/payload.bin",'old payload')
    $oldHash = (Get-FileHash "$AppDir/payload.bin").Hash.ToLowerInvariant()
    Write-EdrJson "$AppDir/payload-manifest.json" @{files=@(@{path='payload.bin';sha256=$oldHash})}
    $oldManifest = [IO.File]::ReadAllText("$AppDir/payload-manifest.json")
    [IO.File]::WriteAllText("$fixture/new.bin",'new payload')
    $newHash = (Get-FileHash "$fixture/new.bin").Hash.ToLowerInvariant()
    $DriverManifestFile = Join-Path $fixture 'incoming.json'
    Write-EdrJson $DriverManifestFile @{files=@(@{path='payload.bin';sha256=$newHash},@{path='added.bin';sha256=$newHash})}
    $TransactionId = '1' * 32
    $Action = 'Preflight'; Invoke-EdrSetup
    $journalRoot = Get-EdrMaintenanceRoot $DataDir
    Check (Test-Path "$journalRoot/journal.json") 'Preflight did not persist its journal'
    [IO.File]::WriteAllText("$AppDir/payload.bin",'incomplete replacement')
    Copy-Item -LiteralPath "$fixture/new.bin" -Destination "$AppDir/added.bin"
    Copy-Item -LiteralPath $DriverManifestFile -Destination "$AppDir/payload-manifest.json" -Force
    # A new process simulates recovery after the installer has disappeared.
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'packaging/windows/setup.ps1') -Action Recover -StageOnly -AppDir $AppDir -DataDir $DataDir
    Check ($LASTEXITCODE -eq 0) 'Recovery in a new process failed'
    Check ([IO.File]::ReadAllText("$AppDir/payload.bin") -eq 'old payload') 'Recovery did not restore the old executable bytes'
    Check (-not (Test-Path "$AppDir/added.bin")) 'Recovery left an added payload file'
    Check ([IO.File]::ReadAllText("$AppDir/payload-manifest.json") -ceq $oldManifest) 'Recovery did not restore the old manifest'
    Check (-not (Test-Path $journalRoot)) 'Recovery did not retire the completed journal'

    $Action = 'Preflight'; Invoke-EdrSetup
    [IO.File]::WriteAllText("$journalRoot/payload/payload.bin",'corrupt backup')
    $Action = 'Rollback'
    $rejected = $false
    try { Invoke-EdrSetup } catch { $rejected = $_.Exception.Message -like '*backup hash mismatch*' }
    Check $rejected 'A corrupted rollback backup was accepted'
    Check (Test-Path "$journalRoot/journal.json") 'A failed recovery discarded its journal'
    [IO.File]::WriteAllText("$journalRoot/payload/payload.bin",'old payload')
    Invoke-EdrSetup

    $Action = 'Preflight'; Invoke-EdrSetup
    Copy-Item -LiteralPath "$fixture/new.bin" -Destination "$AppDir/payload.bin" -Force
    Copy-Item -LiteralPath "$fixture/new.bin" -Destination "$AppDir/added.bin"
    Copy-Item -LiteralPath $DriverManifestFile -Destination "$AppDir/payload-manifest.json" -Force
    $Action = 'Install'; Invoke-EdrSetup
    $TransactionId = '2' * 32
    $Action = 'Commit'
    $rejected = $false
    try { Invoke-EdrSetup } catch { $rejected = $_.Exception.Message -like '*ID mismatch*' }
    Check $rejected 'A different installer committed the transaction'
    $TransactionId = '1' * 32
    Invoke-EdrSetup
    Check (-not (Test-Path $journalRoot)) 'Commit retained a live recovery journal'
    Check ([IO.File]::ReadAllText("$AppDir/payload.bin") -eq 'new payload') 'Commit rolled the new payload back'

    $badPath = $false
    try { Resolve-EdrMaintenanceFile $AppDir '..\outside.bin' | Out-Null } catch { $badPath = $true }
    Check $badPath 'A journal file escaped its application root'
    Initialize-EdrMaintenanceScm # Compile the platform binding without touching services.

    # Exercise Uninstall transaction rollback at every deletion stage + WDM maintenance reboot workflow.
    & {
        $AppDir = Join-Path $fixture 'uninstall-app'
        $DataDir = Join-Path $fixture 'uninstall-state'
        New-Item -ItemType Directory -Path "$AppDir/config","$AppDir/driver","$AppDir/rules",$DataDir | Out-Null
        Copy-Item -LiteralPath (Join-Path $repo 'config/edr.config.json') -Destination "$AppDir/config/edr.config.template.json"
        [IO.File]::WriteAllText("$AppDir/driver/edrdrv.sys", 'wdm-driver-bytes')
        $drvHash = (Get-FileHash "$AppDir/driver/edrdrv.sys").Hash.ToLowerInvariant()
        Write-EdrJson "$AppDir/payload-manifest.json" @{driver_variant='ALL';files=@(@{path='driver/edrdrv.sys';sha256=$drvHash})}
        Initialize-EdrInstallation $AppDir $DataDir $true $true $true

        $script:svcExists = @{edr=$true; 'EDR-Guard'=$true; edrdrv=$true}
        $script:svcState = @{edr='Running'; 'EDR-Guard'='Running'; edrdrv='Running'}
        $script:svcStart = @{edr=2; 'EDR-Guard'=2; edrdrv=1}
        $script:taskExists = $true
        $script:taskRunning = $true
        $script:failStep = ''

        function Assert-EdrSystemDestination { }
        function Set-EdrMaintenanceRecoveryTask { }
        function New-EdrMaintenanceRootDirectory([string]$Root) {
            if (Test-Path -LiteralPath $Root) { throw 'Maintenance snapshot root already exists.' }
            New-Item -ItemType Directory -Path $Root -ErrorAction Stop | Out-Null
        }
        function Initialize-EdrMaintenanceScm { }
        function Get-EdrOwnedService([string]$Name, [string]$ExpectedExe) {
            if (-not $script:svcExists[$Name]) { return $null }
            return [pscustomobject]@{Name=$Name; State=$script:svcState[$Name]; PathName=('"' + $ExpectedExe + '"')}
        }
        function Get-ItemProperty([string]$LiteralPath, [string]$Name) {
            if ($LiteralPath -like '*\edrdrv') {
                return [pscustomobject]@{Start=$script:svcStart['edrdrv']; Type=$(if ($script:currentVariant -in @('MINIFILTER','ALL')) { 2 } else { 1 }); DependOnService=$(if ($script:currentVariant -in @('MINIFILTER','ALL')) { @('FltMgr') } else { @() }); DependOnGroup=@()}
            }
            $svcName = Split-Path -Leaf $LiteralPath
            return [pscustomobject]@{Start=$script:svcStart[$svcName]; DependOnService=@(); DependOnGroup=@()}
        }
        function Get-EdrOwnedConsoleTask([string]$ApplicationDir, [string]$StateDir) {
            if (-not $script:taskExists) { return $null }
            return [pscustomobject]@{State=$(if ($script:taskRunning) { 'Running' } else { 'Ready' })}
        }
        function Export-ScheduledTask { return '<Task/>' }
        function Register-ScheduledTask { $script:taskExists = $true; return [pscustomobject]@{} }
        function Unregister-ScheduledTask {
            if ($script:failStep -eq 'console') { throw 'Injected console task removal failure' }
            $script:taskExists = $false
        }
        function Start-ScheduledTask { $script:taskRunning = $true }
        function Stop-ScheduledTask { $script:taskRunning = $false }
        function Stop-Service([string]$Name) { $script:svcState[$Name] = 'Stopped' }
        function Start-Service([string]$Name) { $script:svcState[$Name] = 'Running' }
        function Get-Service([string]$Name) {
            return [pscustomobject]@{Status=$script:svcState[$Name]} | Add-Member ScriptMethod WaitForStatus { } -PassThru
        }
        function Invoke-EdrFilterUnload { $script:svcState['edrdrv'] = 'Stopped' }
        function Install-EdrAgentService { $script:svcExists['edr'] = $true; $script:svcState['edr'] = 'Stopped' }
        function Remove-EdrAgentService {
            if ($script:failStep -eq 'edr') { throw 'Injected agent removal failure' }
            $script:svcExists['edr'] = $false
        }
        function Install-EdrGuardService { $script:svcExists['EDR-Guard'] = $true; $script:svcState['EDR-Guard'] = 'Stopped' }
        function Remove-EdrGuardService {
            if ($script:failStep -eq 'guard') { throw 'Injected guard removal failure' }
            $script:svcExists['EDR-Guard'] = $false
        }
        function Register-EdrFilterInstances { }
        function Invoke-EdrSc([string[]]$Arguments) {
            if ($Arguments[0] -eq 'delete' -and $Arguments[1] -eq 'edrdrv') {
                if ($script:failStep -eq 'driver') { throw 'Injected driver removal failure' }
                $script:svcExists['edrdrv'] = $false
            } elseif ($Arguments[0] -eq 'create' -and $Arguments[1] -eq 'edrdrv') {
                $script:svcExists['edrdrv'] = $true
                $script:svcState['edrdrv'] = 'Stopped'
            } elseif ($Arguments[0] -eq 'config') {
                $svc = $Arguments[1]
                for ($i = 2; $i -lt $Arguments.Count; $i++) {
                    if ($Arguments[$i] -eq 'start=') {
                        $mode = $Arguments[$i + 1]
                        $script:svcStart[$svc] = @{boot=0;system=1;auto=2;demand=3;disabled=4}[$mode]
                    }
                }
            }
        }
        function Get-EdrMaintenanceSystemSnapshot([string]$ApplicationDir, [string]$StateDir) {
            $services = @(
                [ordered]@{name='edrdrv';image='driver\edrdrv.sys';exists=$script:svcExists['edrdrv'];running=($script:svcState['edrdrv'] -eq 'Running');configuration=[ordered]@{start=$script:svcStart['edrdrv'];dependencies=@('FltMgr');groups=@();recovery=$null}},
                [ordered]@{name='edr';image='edr.exe';exists=$script:svcExists['edr'];running=($script:svcState['edr'] -eq 'Running');configuration=[ordered]@{start=$script:svcStart['edr'];dependencies=@();groups=@();recovery=$null}},
                [ordered]@{name='EDR-Guard';image='edr_guard.exe';exists=$script:svcExists['EDR-Guard'];running=($script:svcState['EDR-Guard'] -eq 'Running');configuration=[ordered]@{start=$script:svcStart['EDR-Guard'];dependencies=@();groups=@();recovery=$null}}
            )
            return [ordered]@{services=$services;driver_contract=(Get-EdrDriverContract $ApplicationDir);console_exists=$script:taskExists;console_running=$script:taskRunning;console_xml='<Task/>'}
        }

        $StageOnly = $false
        $script:currentVariant = 'ALL'
        foreach ($step in @('edr','guard','console','driver')) {
            $script:failStep = $step
            $Action = 'Uninstall'
            $caught = $false
            try { Invoke-EdrSetup } catch { $caught = $_.Exception.Message -like "*Injected*removal failure*" }
            Check $caught ("Uninstall failure at step '$step' was not surfaced")
            Check ($script:svcExists['edr'] -and $script:svcExists['EDR-Guard'] -and $script:svcExists['edrdrv'] -and $script:taskExists) ("Partial uninstall at step '$step' did not compensate deleted services/tasks")
            Check ($script:svcState['edr'] -eq 'Running' -and $script:svcState['EDR-Guard'] -eq 'Running' -and $script:svcState['edrdrv'] -eq 'Running' -and $script:taskRunning) ("Partial uninstall rollback at step '$step' did not restore running state")
            Check (-not (Test-Path (Get-EdrMaintenanceRoot $DataDir))) ("Partial uninstall rollback at step '$step' left a stale journal")
        }

        # WDM (WFP) maintenance reboot preparation -> pre-reboot block -> post-reboot uninstall rollback -> clean uninstall.
        $script:currentVariant = 'WFP'
        Write-EdrJson "$AppDir/payload-manifest.json" @{driver_variant='WFP';files=@(@{path='driver/edrdrv.sys';sha256=$drvHash})}
        $Action = 'PrepareMaintenanceReboot'
        Invoke-EdrSetup
        Check ($script:svcStart['edrdrv'] -eq 3) 'PrepareMaintenanceReboot did not switch WDM edrdrv to demand start'
        Check ($script:svcState['edr'] -eq 'Stopped' -and $script:svcState['EDR-Guard'] -eq 'Stopped') 'PrepareMaintenanceReboot did not stop user-mode services'
        Check (Test-Path (Join-Path (Get-EdrMaintenanceRoot $DataDir) 'journal.json')) 'PrepareMaintenanceReboot did not persist awaiting_reboot journal'

        # Before reboot (edrdrv still Running), Uninstall must refuse and preserve the awaiting_reboot journal.
        $Action = 'Uninstall'
        $blockedBeforeReboot = $false
        try { Invoke-EdrSetup } catch { $blockedBeforeReboot = $_.Exception.Message -like '*requires maintenance reboot*' }
        Check $blockedBeforeReboot 'Uninstall allowed removal of a still-loaded WDM driver before reboot'
        Check (Test-Path (Join-Path (Get-EdrMaintenanceRoot $DataDir) 'journal.json')) 'Pre-reboot rejection discarded the WDM maintenance journal'

        # Simulate Windows reboot: edrdrv is now Stopped (demand-start).
        $script:svcState['edrdrv'] = 'Stopped'
        $Action = 'Recover'
        Invoke-EdrSetup
        Invoke-EdrSetup
        Check ($script:svcStart['edrdrv'] -eq 3 -and $script:svcState['edrdrv'] -eq 'Stopped') 'Startup recovery undid a planned reboot'
        Check (Test-Path (Join-Path (Get-EdrMaintenanceRoot $DataDir) 'journal.json')) 'Startup discarded prepared state'
        $TransactionId = '' # Manual WDM cancellation has no installer transaction ID.
        $Action = 'Rollback'
        Invoke-EdrSetup
        Check ($script:svcStart['edrdrv'] -eq 1 -and $script:svcState['edrdrv'] -eq 'Running') 'Explicit cancellation failed'
        $Action = 'PrepareMaintenanceReboot'
        Invoke-EdrSetup
        $script:svcState['edrdrv'] = 'Stopped'
        $Action = 'Uninstall'
        $script:failStep = 'driver'
        $failedPostReboot = $false
        try { Invoke-EdrSetup } catch { $failedPostReboot = $_.Exception.Message -like '*Injected driver removal failure*' }
        Check $failedPostReboot 'Post-reboot uninstall did not reach driver deletion'
        Check ($script:svcStart['edrdrv'] -eq 1 -and $script:svcState['edrdrv'] -eq 'Running' -and $script:svcState['edr'] -eq 'Running') 'Failed post-reboot uninstall did not restore pre-maintenance WDM system-start running state'

        # Now prepare maintenance reboot again, simulate reboot, and complete full uninstall cleanly.
        $script:failStep = ''
        $Action = 'PrepareMaintenanceReboot'; Invoke-EdrSetup
        $script:svcState['edrdrv'] = 'Stopped'
        $Action = 'Uninstall'; Invoke-EdrSetup
        Check (-not $script:svcExists['edr'] -and -not $script:svcExists['EDR-Guard'] -and -not $script:svcExists['edrdrv'] -and -not $script:taskExists) 'Clean uninstall after WDM maintenance reboot left system objects behind'
        Check (-not (Test-Path (Get-EdrMaintenanceRoot $DataDir))) 'Clean uninstall left a maintenance journal behind'
    }
    'PASS persistent maintenance rollback, crash recovery, backup integrity, commit ownership, path confinement, uninstall compensation and WDM maintenance reboot'
} finally {
    $absolute = [IO.Path]::GetFullPath($fixture)
    $prefix = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if (-not $absolute.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe maintenance fixture cleanup path.' }
    Remove-Item -LiteralPath $absolute -Recurse -Force
}
