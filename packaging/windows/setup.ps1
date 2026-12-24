param(
    [ValidateSet('Preflight','Install','Uninstall','Commit','Rollback','Recover','PrepareMaintenanceReboot')][string]$Action = 'Install',
    [string]$AppDir, [string]$DataDir,
    [switch]$Console, [switch]$Driver, [switch]$StartServices,
    [switch]$StageOnly, [string]$DriverFile, [string]$DriverThumbprint, [string]$DriverManifestFile,
    [string]$ResultFile,
    [ValidatePattern('^[a-fA-F0-9]{32,64}$')][string]$TransactionId
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'maintenance.ps1')
$script:MaintenanceSetupSource = $PSCommandPath

function Assert-EdrLocalPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -notmatch '^[A-Za-z]:\\' -or
        $Path.IndexOfAny([char[]]@([char]0,[char]10,[char]13,[char]34)) -ge 0) {
        throw 'A local absolute Windows path without control characters is required.'
    }
    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        if (Test-Path -LiteralPath $current) {
            if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw ('Reparse points are not allowed: ' + $current)
            }
        }
        $parent = Split-Path -Parent $current
        if ($parent -eq $current) { break }
        $current = $parent
    }
}

function Read-EdrMarker([string]$StateDir, [string]$ApplicationDir) {
    $marker = Join-Path $StateDir 'installation.json'
    if (Test-Path -LiteralPath $marker) {
        $state = Get-Content -LiteralPath $marker -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($state.app_dir -ne [IO.Path]::GetFullPath($ApplicationDir)) {
            throw 'This data directory belongs to another EDR installation.'
        }
        return $state
    }
    if ((Test-Path -LiteralPath $StateDir) -and
        @(Get-ChildItem -LiteralPath $StateDir -Force).Count -ne 0) {
        throw 'Refusing to overwrite an existing unowned data directory.'
    }
    return $null
}

function Write-EdrJson([string]$Path, $Value) {
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 64), [Text.UTF8Encoding]::new($false))
}

function New-EdrSecret {
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function Initialize-EdrInstallation {
    param([string]$ApplicationDir, [string]$StateDir,
          [bool]$WithConsole, [bool]$WithDriver, [bool]$Staging)
    Assert-EdrLocalPath $ApplicationDir
    Assert-EdrLocalPath $StateDir
    $previous = Read-EdrMarker $StateDir $ApplicationDir
    foreach ($path in @($StateDir,(Join-Path $StateDir 'config'),(Join-Path $StateDir 'agent'),(Join-Path $StateDir 'console'))) {
        New-Item -ItemType Directory -Path $path -Force | Out-Null
    }
    if (-not $Staging) {
        & "$env:SystemRoot\System32\icacls.exe" $StateDir '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not protect EDR state and credentials.' }
    }
    $keysPath = Join-Path $StateDir 'console-keys.json'
    $configPath = Join-Path $StateDir 'config\edr.config.json'
    if (-not (Test-Path -LiteralPath $keysPath)) {
        if (Test-Path -LiteralPath $configPath) { throw 'Existing configuration has no matching credentials; restore the original key file.' }
        $keys = [ordered]@{ingest=(New-EdrSecret);read=(New-EdrSecret);admin=(New-EdrSecret)}
        Write-EdrJson $keysPath $keys
        [IO.File]::WriteAllText((Join-Path $StateDir 'console-access.txt'),
            "EDR local console: http://127.0.0.1:8080`r`nRead API key: $($keys.read)`r`nAdmin API key: $($keys.admin)`r`nKeep this administrator-only file private.`r`n")
    }
    $keys = Get-Content -LiteralPath $keysPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not (Test-Path -LiteralPath $configPath)) {
        $cfg = Get-Content -LiteralPath (Join-Path $ApplicationDir 'config\edr.config.template.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $cfg.enable_driver_collector = $WithDriver
        $cfg.enable_imonitor = $false
        $cfg.driver_enable_block = $false
        $cfg.enable_host_isolation = $false
        $cfg.auto_response.enable = $false
        $cfg.response_channel.enable = $false
        $cfg.webhook.enable = $false
        $cfg.alerts_path = Join-Path $StateDir 'agent\alerts.jsonl'
        $cfg.rules_path = Join-Path $ApplicationDir 'rules\rules.json'
        $cfg.reporter.enable = $WithConsole
        $cfg.reporter.url = 'http://127.0.0.1:8080/ingest'
        $cfg.reporter.api_key = $keys.ingest
        $cfg.reporter.spool.directory = Join-Path $StateDir 'agent\spool\alerts'
        $cfg.reporter.spool.event_directory = Join-Path $StateDir 'agent\spool\events'
        $cfg.event_log_replay.checkpoint_directory = Join-Path $StateDir 'agent\checkpoints'
        $cfg.correlation.incident_path = Join-Path $StateDir 'console\incidents.jsonl'
        Write-EdrJson $configPath $cfg
    }
    if ($previous -and (($WithDriver -and -not $previous.driver) -or ($WithConsole -and -not $previous.console))) {
        $cfg = Get-Content -LiteralPath $configPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($WithDriver -and -not $previous.driver) { $cfg.enable_driver_collector = $true }
        if ($WithConsole -and -not $previous.console) {
            $cfg.reporter.enable = $true
            $cfg.reporter.url = 'http://127.0.0.1:8080/ingest'
            $cfg.reporter.api_key = $keys.ingest
        }
        Write-EdrJson $configPath $cfg
    }
    $withExistingConsole = $WithConsole -or ($previous -and $previous.console)
    $withExistingDriver = $WithDriver -or ($previous -and $previous.driver)
    Write-EdrJson (Join-Path $StateDir 'installation.json') ([ordered]@{
        version=1; app_dir=[IO.Path]::GetFullPath($ApplicationDir)
        console=[bool]$withExistingConsole;driver=[bool]$withExistingDriver;staging=$Staging
    })
}

function Assert-EdrDriverReady([string]$DriverFile, [string]$ExpectedThumbprint) {
    if ($ExpectedThumbprint -notmatch '^[A-Fa-f0-9]{40}$') { throw 'Missing pinned driver signer.' }
    $sig = Get-AuthenticodeSignature -LiteralPath $DriverFile
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $ExpectedThumbprint) {
        throw 'The optional test driver requires its signing certificate to be trusted on the target test VM. Uncheck the driver component to install user-mode EDR.'
    }
    if (-not ('EdrInstallerCodeIntegrity' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class EdrInstallerCodeIntegrity {
    [StructLayout(LayoutKind.Sequential)] public struct Info { public uint Length, Options; }
    [DllImport("ntdll.dll")] private static extern int NtQuerySystemInformation(int c, ref Info i, int l, out int r);
    public static bool TestSigningEnabled() {
        Info i = new Info(); i.Length = 8; int r;
        return NtQuerySystemInformation(103, ref i, 8, out r) == 0 && (i.Options & 2) != 0;
    }
}
'@
    }
    if (-not [EdrInstallerCodeIntegrity]::TestSigningEnabled()) {
        throw 'This driver is test-signed. Prepare a test VM with test-signing enabled, or uncheck the driver component. Setup does not change boot security.'
    }
}

function Assert-EdrSystemDestination([string]$ApplicationDir) {
    $prefix = [IO.Path]::GetFullPath($env:ProgramFiles).TrimEnd('\') + '\'
    if (-not [IO.Path]::GetFullPath($ApplicationDir).StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Service installation must be inside the protected Program Files directory.'
    }
}

function Get-EdrOwnedService([string]$Name, [string]$ExpectedExe) {
    $class = if ($Name -eq 'edrdrv') { 'Win32_SystemDriver' } else { 'Win32_Service' }
    $svc = Get-CimInstance $class -Filter ("Name='" + $Name + "'")
    if ($svc) {
        if ($Name -eq 'edrdrv') {
            $binary = $svc.PathName.Trim('"')
            if ($binary.StartsWith('\??\')) { $binary = $binary.Substring(4).Trim('"') }
            $ownedPathMatches = $binary -eq $ExpectedExe
        } else {
            $ownedPathMatches = $svc.PathName.StartsWith(('"' + $ExpectedExe + '"'),[StringComparison]::OrdinalIgnoreCase)
        }
        if (-not $ownedPathMatches) { throw ('Refusing to modify a service owned by another installation: ' + $Name) }
    }
    return $svc
}

function Get-EdrOwnedConsoleTask([string]$ApplicationDir, [string]$StateDir) {
    try {
        $task = Get-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' -ErrorAction Stop
    } catch {
        if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { return $null }
        throw
    }
    if ($task) {
        $expected = Join-Path $ApplicationDir 'runtime\node.exe'
        $arguments = '"' + (Join-Path $ApplicationDir 'console\installed-launcher.js') + '" "' + $StateDir + '"'
        if ($task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ne $expected -or
            $task.Actions[0].Arguments -ne $arguments) {
            throw 'Refusing to change an unrelated console task.'
        }
    }
    return $task
}

function Stop-EdrOwnedComponents([string]$ApplicationDir, [string]$StateDir) {
    $null = Read-EdrMarker $StateDir $ApplicationDir
    $guard = Get-EdrOwnedService 'EDR-Guard' (Join-Path $ApplicationDir 'edr_guard.exe')
    $svc = Get-EdrOwnedService 'edr' (Join-Path $ApplicationDir 'edr.exe')
    $task = Get-EdrOwnedConsoleTask $ApplicationDir $StateDir
    # Stop the supervisor before its target so it cannot race repair or uninstall.
    if ($guard -and $guard.State -ne 'Stopped') {
        Stop-Service -Name 'EDR-Guard' -ErrorAction Stop
        (Get-Service -Name 'EDR-Guard').WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
    }
    if ($svc -and $svc.State -ne 'Stopped') {
        Stop-Service -Name edr -ErrorAction Stop
        (Get-Service -Name edr).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
    }
    if ($task -and $task.State -eq 'Running') {
        [IO.File]::WriteAllText((Join-Path $StateDir 'console\shutdown.request'), 'stop')
        $limit = [DateTime]::UtcNow.AddSeconds(15)
        while ((Get-EdrOwnedConsoleTask $ApplicationDir $StateDir).State -eq 'Running' -and [DateTime]::UtcNow -lt $limit) { Start-Sleep -Milliseconds 100 }
        if ((Get-EdrOwnedConsoleTask $ApplicationDir $StateDir).State -eq 'Running') { Stop-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' }
    }
}

function Invoke-EdrSc([string[]]$Arguments) {
    & "$env:SystemRoot\System32\sc.exe" @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw ('Service configuration failed: ' + ($Arguments -join ' ')) }
}

# The package builder derives this variant from verified build provenance.
# Bind it to the actual image before using it to select SCM/unload semantics.
function Get-EdrDriverContract([string]$ApplicationDir, [string]$ImagePath, [string]$ManifestPath) {
    if (-not $ImagePath) { $ImagePath = Join-Path $ApplicationDir 'driver\edrdrv.sys' }
    if (-not $ManifestPath) { $ManifestPath = Join-Path $ApplicationDir 'payload-manifest.json' }
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $variant = [string]$manifest.driver_variant
    if ($variant -cnotin @('NONE','WFP','MINIFILTER','ALL')) { throw 'Missing or invalid verified driver variant.' }
    $entry = @($manifest.files | Where-Object { $_.path -ceq 'driver/edrdrv.sys' })
    if ($entry.Count -ne 1 -or $entry[0].sha256 -notmatch '^[0-9a-fA-F]{64}$' -or
        (Get-FileHash -LiteralPath $ImagePath -Algorithm SHA256).Hash -ine $entry[0].sha256) {
        throw 'Driver image does not match its variant manifest.'
    }
    $filter = $variant -in @('MINIFILTER','ALL')
    return [pscustomobject]@{Variant=$variant; IsFilter=$filter;
        ServiceType=$(if ($filter) { 'filesys' } else { 'kernel' });
        TypeValue=$(if ($filter) { 2 } else { 1 });
        Dependencies=$(if ($filter) { @('FltMgr') } else { @() })}
}

function Assert-EdrDriverServiceContract($Contract) {
    $properties = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\edrdrv' -ErrorAction Stop
    $dependencies = @($properties.DependOnService | Where-Object { $_ })
    $groups = @($properties.DependOnGroup | Where-Object { $_ })
    if ([int]$properties.Type -ne $Contract.TypeValue -or $groups.Count -ne 0 -or
        ($dependencies -join '/') -ine (@($Contract.Dependencies) -join '/')) {
        throw 'Installed driver SCM type/dependencies differ from the verified variant. Uninstall the existing driver before changing its contract.'
    }
}

function Invoke-EdrFilterUnload {
    & "$env:SystemRoot\System32\fltmc.exe" unload edrdrv | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Driver unload failed; driver files and service have been preserved.' }
}

function Stop-EdrOwnedDriver([string]$ApplicationDir, $Contract) {
    $owned = Get-EdrOwnedService 'edrdrv' (Join-Path $ApplicationDir 'driver\edrdrv.sys')
    if (-not $owned) { return }
    Assert-EdrDriverServiceContract $Contract
    if ($owned.State -ne 'Stopped') {
        if (-not $Contract.IsFilter) { throw 'The loaded WDM driver requires maintenance reboot before replacement or removal.' }
        Invoke-EdrFilterUnload
        (Get-Service -Name edrdrv -ErrorAction Stop).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
        if ((Get-EdrOwnedService 'edrdrv' (Join-Path $ApplicationDir 'driver\edrdrv.sys')).State -ne 'Stopped') {
            throw 'Driver stop was not confirmed; driver files and service have been preserved.'
        }
    }
}

function Stop-EdrDeploymentForMaintenance([string]$ApplicationDir, [string]$StateDir, $DriverContract) {
    # Snapshot owned components before mutating any of them. Restore only the
    # components that were running when maintenance began.
    $services = [ordered]@{}
    if ($DriverContract) { $services['edrdrv'] = Join-Path $ApplicationDir 'driver\edrdrv.sys' }
    $services['edr'] = Join-Path $ApplicationDir 'edr.exe'
    $services['EDR-Guard'] = Join-Path $ApplicationDir 'edr_guard.exe'
    $running = @{}
    foreach ($name in $services.Keys) {
        $owned = Get-EdrOwnedService $name $services[$name]
        if ($owned -and $owned.State -notin @('Running','Stopped')) { throw "Wait for service $name to settle before maintenance." }
        $running[$name] = $owned -and $owned.State -eq 'Running'
    }
    if ($DriverContract -and -not $DriverContract.IsFilter -and $running['edrdrv']) {
        throw 'The loaded WDM driver requires maintenance reboot before replacement or removal.'
    }
    $task = Get-EdrOwnedConsoleTask $ApplicationDir $StateDir
    $consoleRunning = $task -and $task.State -eq 'Running'
    try {
        Stop-EdrOwnedComponents $ApplicationDir $StateDir
        if ($DriverContract) { Stop-EdrOwnedDriver $ApplicationDir $DriverContract }
    } catch {
        $stopFailure = $_.Exception.Message
        $restoreErrors = [Collections.Generic.List[string]]::new()
        foreach ($name in @('edrdrv','console','edr','EDR-Guard')) {
            try {
                if ($name -eq 'console' -and $consoleRunning) {
                    $currentTask = Get-EdrOwnedConsoleTask $ApplicationDir $StateDir
                    if (-not $currentTask) { throw 'The original console task is missing.' }
                    if ($currentTask.State -ne 'Running') {
                        Start-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' -ErrorAction Stop
                    }
                } elseif ($running[$name]) {
                    $currentService = Get-EdrOwnedService $name $services[$name]
                    if (-not $currentService) { throw 'The original service is missing.' }
                    if ($currentService.State -ne 'Running') {
                        Start-Service -Name $name -ErrorAction Stop
                        (Get-Service -Name $name).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
                    }
                }
            } catch { $restoreErrors.Add("$name ($($_.Exception.Message))") }
        }
        if ($restoreErrors.Count) { throw ($stopFailure + ' Service state restoration failed: ' + ($restoreErrors -join ', ')) }
        throw
    }
}

function Install-EdrAgentService([string]$ApplicationDir, [string]$ConfigPath) {
    & (Join-Path $ApplicationDir 'edr.exe') --install-service --config $ConfigPath --rules (Join-Path $ApplicationDir 'rules\rules.json')
    if ($LASTEXITCODE -ne 0) { throw 'Agent service registration failed.' }
}

function Remove-EdrAgentService([string]$ApplicationDir) {
    & (Join-Path $ApplicationDir 'edr.exe') --uninstall-service
    if ($LASTEXITCODE -ne 0) { throw 'Agent service removal failed.' }
}

function Register-EdrFilterInstances {
    foreach ($suffix in @('Instances','Parameters\Instances')) {
        $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\edrdrv\' + $suffix
        New-Item -Path ($root + '\EDR Instance') -Force | Out-Null
        New-ItemProperty -Path $root -Name DefaultInstance -Value 'EDR Instance' -Force | Out-Null
        New-ItemProperty -Path ($root + '\EDR Instance') -Name Altitude -Value '370000' -Force | Out-Null
        New-ItemProperty -Path ($root + '\EDR Instance') -Name Flags -PropertyType DWord -Value 0 -Force | Out-Null
    }
}

function Install-EdrGuardService([string]$ApplicationDir) {
    & (Join-Path $ApplicationDir 'edr_guard.exe') --install-service
    if ($LASTEXITCODE -ne 0) { throw 'Guard service registration failed.' }
}

function Get-EdrAgentDependencies {
    $properties = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\edr' -ErrorAction Stop
    foreach ($name in @($properties.DependOnService)) { if ($name) { [string]$name } }
    foreach ($name in @($properties.DependOnGroup)) { if ($name) { '+' + $name } }
}

function Get-EdrDependencyArgument([string[]]$Names) {
    if (-not $Names -or $Names.Count -eq 0) { return '/' }
    return ($Names -join '/')
}

function Get-EdrDriverStartMode {
    $value = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\edrdrv' -Name Start -ErrorAction Stop).Start
    switch ([int]$value) {
        0 { return 'boot' }
        1 { return 'system' }
        2 { return 'auto' }
        3 { return 'demand' }
        4 { return 'disabled' }
        default { throw 'The installed EDR driver has an unsupported SCM start type.' }
    }
}

function Configure-EdrRecoveryPolicy([string]$ApplicationDir) {
    & (Join-Path $ApplicationDir 'edr_guard.exe') --configure-recovery
    if ($LASTEXITCODE -ne 0) { throw 'EDR service recovery policy configuration failed.' }
}

function Remove-EdrGuardService([string]$ApplicationDir) {
    & (Join-Path $ApplicationDir 'edr_guard.exe') --uninstall-service
    if ($LASTEXITCODE -ne 0) { throw 'Guard service removal failed.' }
}

function Invoke-EdrSetupCore {
    Assert-EdrLocalPath $AppDir
    Assert-EdrLocalPath $DataDir
    if (-not $StageOnly) { Assert-EdrSystemDestination $AppDir }
    if ($Action -eq 'Preflight') {
        $previous = Read-EdrMarker $DataDir $AppDir
        if ($previous -and (($previous.console -and -not $Console) -or ($previous.driver -and -not $Driver))) {
            throw 'Keep previously installed components selected for repair. Use uninstall to remove components.'
        }
        $incomingContract = $null
        if ($Driver) {
            Assert-EdrDriverReady $DriverFile $DriverThumbprint
            $incomingContract = Get-EdrDriverContract $AppDir $DriverFile $DriverManifestFile
        }
        $installedContract = $null
        if (-not $StageOnly) {
            $existingDriver = Get-EdrOwnedService 'edrdrv' (Join-Path $AppDir 'driver\edrdrv.sys')
            if ($existingDriver) {
                if (-not $Driver) { throw 'Keep the installed driver selected until it is explicitly uninstalled.' }
                $installedContract = Get-EdrDriverContract $AppDir
                Assert-EdrDriverServiceContract $installedContract
                if ($installedContract.Variant -cne $incomingContract.Variant) { throw 'Driver variant changes require uninstall before replacement.' }
            }
        }
        if (-not $StageOnly) {
            Stop-EdrDeploymentForMaintenance $AppDir $DataDir $installedContract
        }
        return
    }
    if ($Action -eq 'Uninstall') {
        $state = Read-EdrMarker $DataDir $AppDir
        if (-not $StageOnly) {
            $installedContract = if ($state.driver) { Get-EdrDriverContract $AppDir } else { $null }
            Stop-EdrDeploymentForMaintenance $AppDir $DataDir $installedContract
            if (Get-EdrOwnedService 'edr' (Join-Path $AppDir 'edr.exe')) {
                Remove-EdrAgentService $AppDir
            }
            if (Get-EdrOwnedService 'EDR-Guard' (Join-Path $AppDir 'edr_guard.exe')) {
                Remove-EdrGuardService $AppDir
            }
            if ($state.console -and (Get-EdrOwnedConsoleTask $AppDir $DataDir)) { Unregister-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' -Confirm:$false -ErrorAction Stop }
            if ($state.driver) {
                $driverSvc = Get-EdrOwnedService 'edrdrv' (Join-Path $AppDir 'driver\edrdrv.sys')
                if ($driverSvc) {
                    Invoke-EdrSc -Arguments @('delete','edrdrv')
                }
            }
        }
        return # Preserve configuration, credentials and telemetry on uninstall.
    }
    $driverContract = $null
    if ($Driver) {
        $driverContract = Get-EdrDriverContract $AppDir
        if (-not $StageOnly) {
            $existingDriver = Get-EdrOwnedService 'edrdrv' (Join-Path $AppDir 'driver\edrdrv.sys')
            if ($existingDriver) {
                Assert-EdrDriverServiceContract $driverContract
                if ($existingDriver.State -ne 'Stopped') { throw 'Driver must be stopped during preflight before installation.' }
            }
        }
    }
    if ($Console -and -not $StageOnly) { $null = Get-EdrOwnedConsoleTask $AppDir $DataDir }
    Initialize-EdrInstallation $AppDir $DataDir ([bool]$Console) ([bool]$Driver) ([bool]$StageOnly)
    if ($StageOnly) { return }
    $config = Join-Path $DataDir 'config\edr.config.json'
    $newAgent = $false
    $newGuard = $false
    $newDriver = $false
    $newConsoleTask = $false
    $dependenciesChanged = $false
    $previousDependencies = @()
    $agentServiceExists = $false
    $driverStartChanged = $false
    $previousDriverStartMode = $null
    try {
    if ($Driver) {
        Assert-EdrDriverReady (Join-Path $AppDir 'driver\edrdrv.sys') $DriverThumbprint
        if (-not (Get-EdrOwnedService 'edrdrv' (Join-Path $AppDir 'driver\edrdrv.sys'))) {
            Invoke-EdrSc -Arguments @('create','edrdrv','type=',$driverContract.ServiceType,'start=','system','depend=',(Get-EdrDependencyArgument $driverContract.Dependencies),'binPath=',('"' + (Join-Path $AppDir 'driver\edrdrv.sys') + '"'))
            $newDriver = $true
            if ($driverContract.IsFilter) {
                foreach ($suffix in @('Instances','Parameters\Instances')) {
                    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\edrdrv\' + $suffix
                    New-Item -Path ($root + '\EDR Instance') -Force | Out-Null
                    New-ItemProperty -Path $root -Name DefaultInstance -Value 'EDR Instance' -Force | Out-Null
                    New-ItemProperty -Path ($root + '\EDR Instance') -Name Altitude -Value '370000' -Force | Out-Null
                    New-ItemProperty -Path ($root + '\EDR Instance') -Name Flags -PropertyType DWord -Value 0 -Force | Out-Null
                }
            }
        } else {
            $previousDriverStartMode = Get-EdrDriverStartMode
            if ($previousDriverStartMode -ne 'system') {
                Invoke-EdrSc -Arguments @('config','edrdrv','start=','system')
                $driverStartChanged = $true
            }
        }
    }
    $existingAgent = Get-EdrOwnedService 'edr' (Join-Path $AppDir 'edr.exe')
    if (-not $existingAgent) {
        & (Join-Path $AppDir 'edr.exe') --install-service --config $config --rules (Join-Path $AppDir 'rules\rules.json')
        if ($LASTEXITCODE -ne 0) { throw 'Agent service registration failed.' }
        $newAgent = $true
    } else {
        $agentServiceExists = $true
    }
    if (-not (Get-EdrOwnedService 'EDR-Guard' (Join-Path $AppDir 'edr_guard.exe'))) {
        Install-EdrGuardService $AppDir
        $newGuard = $true
    }
    if ($agentServiceExists) {
        $previousDependencies = @(Get-EdrAgentDependencies)
        $desiredDependencies = @($previousDependencies | Where-Object { $_ -and $_.TrimStart('+') -ine 'edrdrv' })
        if (($desiredDependencies -join '/') -cne ($previousDependencies -join '/')) {
            Invoke-EdrSc -Arguments @('config','edr','depend=',(Get-EdrDependencyArgument $desiredDependencies))
            $dependenciesChanged = $true
        }
    }
    if ($Console) {
        $previousTask = Get-EdrOwnedConsoleTask $AppDir $DataDir
        $consoleArguments = '"' + (Join-Path $AppDir 'console\installed-launcher.js') + '" "' + $DataDir + '"'
        $taskAction = New-ScheduledTaskAction -Execute (Join-Path $AppDir 'runtime\node.exe') -Argument $consoleArguments -WorkingDirectory (Join-Path $AppDir 'console')
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' -Action $taskAction -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Settings $settings -Force | Out-Null
        $newConsoleTask = -not $previousTask
    }
    if ($StartServices) {
        if ($Driver) {
            Start-Service -Name edrdrv -ErrorAction Stop
            (Get-Service -Name edrdrv -ErrorAction Stop).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
        }
        if ($Console) { Start-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' }
        if ($Console) {
            $keys = Get-Content -LiteralPath (Join-Path $DataDir 'console-keys.json') -Raw -Encoding UTF8 | ConvertFrom-Json
            $ready = $false
            $limit = [DateTime]::UtcNow.AddSeconds(15)
            while ([DateTime]::UtcNow -lt $limit -and -not $ready) {
                try {
                    $null = Invoke-RestMethod -Uri 'http://127.0.0.1:8080/api/alerts?limit=1' -Headers @{'X-API-Key'=$keys.read} -TimeoutSec 2
                    $ready = $true
                } catch { Start-Sleep -Milliseconds 250 }
            }
            if (-not $ready) { throw 'The local console did not become ready. Check console\service.log and port 8080.' }
        }
        Start-Service -Name edr -ErrorAction Stop
        (Get-Service -Name edr).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
        Start-Service -Name 'EDR-Guard' -ErrorAction Stop
        (Get-Service -Name 'EDR-Guard').WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
    }
    # Last fallible operation: the CLI rolls both policies back on failure.
    Configure-EdrRecoveryPolicy $AppDir
    } catch {
        $originalError = $_
        # Stop supervision before undoing deployment state.
        foreach ($entry in @(@('EDR-Guard','edr_guard.exe'), @('edr','edr.exe'))) {
            try {
                $owned = Get-EdrOwnedService $entry[0] (Join-Path $AppDir $entry[1])
                if ($owned -and $owned.State -ne 'Stopped') {
                    Stop-Service -Name $entry[0] -ErrorAction Stop
                    (Get-Service -Name $entry[0]).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))
                }
            } catch { Write-Warning ('Rollback could not stop ' + $entry[0] + ': ' + $_.Exception.Message) }
        }
        $restoredLegacyDriverDependency = $dependenciesChanged -and
            @($previousDependencies | Where-Object { $_ -and $_.TrimStart('+') -ieq 'edrdrv' }).Count -gt 0
        # Restore existing service configuration before removing a new driver service.
        if ($dependenciesChanged -and -not $newAgent) {
            Invoke-EdrSc -Arguments @('config','edr','depend=',(Get-EdrDependencyArgument $previousDependencies))
        }
        if ($driverStartChanged -and -not $newDriver) {
            Invoke-EdrSc -Arguments @('config','edrdrv','start=',$previousDriverStartMode)
        }
        if ($newGuard) { Remove-EdrGuardService $AppDir }
        if ($newAgent) { & (Join-Path $AppDir 'edr.exe') --uninstall-service | Out-Null }
        if ($newConsoleTask) {
            Stop-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue
        }
        if ($newDriver) {
            try {
                Stop-EdrOwnedDriver $AppDir $driverContract
                Invoke-EdrSc -Arguments @('delete','edrdrv')
            } catch { throw ($originalError.Exception.Message + ' Driver rollback failed; service preserved: ' + $_.Exception.Message) }
        }
        $failureMessage = $originalError.Exception.Message
        if ($restoredLegacyDriverDependency) {
            $failureMessage += ' The previous edrdrv service dependency was restored; if that driver fails to start, the edr agent may also fail to start.'
        }
        throw $failureMessage
    }
}

function Invoke-EdrSetup {
    Assert-EdrLocalPath $AppDir
    Assert-EdrLocalPath $DataDir
    if (-not $StageOnly) { Assert-EdrSystemDestination $AppDir }
    $root = Get-EdrMaintenanceRoot $DataDir
    Assert-EdrLocalPath $root
    $lockPath = $root + '.lock'
    New-Item -ItemType Directory -Path (Split-Path -Parent $lockPath) -Force | Out-Null
    $lock = [IO.FileStream]::new($lockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,
        [IO.FileShare]::None,4096,[IO.FileOptions]::DeleteOnClose)
    try {
        if ($Action -eq 'PrepareMaintenanceReboot') {
            Start-EdrWdmMaintenanceReboot $AppDir $DataDir
            try {
                if (-not $StageOnly) {
                    Stop-EdrOwnedComponents $AppDir $DataDir
                    Invoke-EdrSc -Arguments @('config','edrdrv','start=','demand')
                }
                $journal = Get-Content -LiteralPath (Join-Path $root 'journal.json') -Raw -Encoding UTF8 | ConvertFrom-Json
                $journal.phase = 'awaiting_reboot'
                Write-EdrMaintenanceJournal $root $journal
            } catch {
                $failure = $_
                Restore-EdrMaintenance $AppDir $DataDir
                throw $failure
            }
            return
        }
        if ($Action -eq 'Uninstall') {
            Start-EdrUninstallMaintenance $AppDir $DataDir
            try { Invoke-EdrSetupCore }
            catch {
                $failure = $_
                Restore-EdrMaintenance $AppDir $DataDir
                throw $failure
            }
            $journal = Get-Content -LiteralPath (Join-Path $root 'journal.json') -Raw -Encoding UTF8 | ConvertFrom-Json
            $journal.phase = 'committed'
            Write-EdrMaintenanceJournal $root $journal
            Remove-EdrMaintenanceSnapshot $root
            return
        }
        if ($Action -in @('Rollback','Recover')) {
            if ($Action -eq 'Rollback' -and $TransactionId -and (Test-Path -LiteralPath (Join-Path $root 'journal.json'))) {
                $ownedJournal = Get-Content -LiteralPath (Join-Path $root 'journal.json') -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($ownedJournal.transaction_id -cne $TransactionId) { throw 'Installation rollback transaction ID mismatch.' }
            }
            Restore-EdrMaintenance $AppDir $DataDir -StartupRecovery:($Action -eq 'Recover')
            return
        }
        if (-not $TransactionId) { throw 'Installation requires a transaction ID shared by Preflight, Install and Commit.' }
        if ($Action -eq 'Preflight') {
            if (-not $DriverManifestFile -or -not (Test-Path -LiteralPath $DriverManifestFile -PathType Leaf)) {
                throw 'Installation preflight requires the incoming payload manifest.'
            }
            Start-EdrMaintenance $AppDir $DataDir $DriverManifestFile
            $journal = Get-Content -LiteralPath (Join-Path $root 'journal.json') -Raw -Encoding UTF8 | ConvertFrom-Json
            $journal | Add-Member -NotePropertyName transaction_id -NotePropertyValue $TransactionId
            $journal.phase = 'stopping'
            Write-EdrMaintenanceJournal $root $journal
            try { Invoke-EdrSetupCore }
            catch {
                $failure = $_
                Restore-EdrMaintenance $AppDir $DataDir
                throw $failure
            }
            $journal.phase = 'replacing'
            Write-EdrMaintenanceJournal $root $journal
            return
        }
        $journal = Get-Content -LiteralPath (Join-Path $root 'journal.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($journal.transaction_id -cne $TransactionId) { throw 'Installation transaction ID mismatch.' }
        if ($Action -eq 'Commit') {
            if ($journal.phase -ne 'integrated') { throw 'Installation was not integrated before commit.' }
            $journal.phase = 'committed'
            Write-EdrMaintenanceJournal $root $journal
            Remove-EdrMaintenanceSnapshot $root
            return
        }
        if ($journal.phase -ne 'replacing') { throw 'Installation transaction is not ready for integration.' }
        try { Invoke-EdrSetupCore }
        catch {
            $failure = $_
            Restore-EdrMaintenance $AppDir $DataDir
            throw $failure
        }
        $journal.phase = 'integrated'
        Write-EdrMaintenanceJournal $root $journal
    } finally { $lock.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') {
    try { Invoke-EdrSetup; exit 0 }
    catch {
        if ($ResultFile) { [IO.File]::WriteAllText($ResultFile, $_.Exception.Message, [Text.UTF8Encoding]::new($false)) }
        Write-Error $_ -ErrorAction Continue
        exit 1
    }
}
