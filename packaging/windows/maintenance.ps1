# Durable deployment journal. This file is also copied beside the extracted
# preflight helper so recovery survives replacement of the application files.

function Initialize-EdrMaintenanceScm {
    if ('EdrMaintenanceScm' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class EdrMaintenanceScm {
    public sealed class Policy {
        public uint Reset;
        public string Reboot, Command;
        public uint[] Types, Delays;
        public bool NonCrash;
    }
    [StructLayout(LayoutKind.Sequential)] struct Actions {
        public uint Reset;
        public IntPtr Reboot, Command;
        public uint Count;
        public IntPtr Entries;
    }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenSCManager(string machine,string database,uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenService(IntPtr scm,string name,uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool QueryServiceConfig2(IntPtr service,uint level,IntPtr buffer,uint size,out uint needed);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool ChangeServiceConfig2(IntPtr service,uint level,IntPtr buffer);
    [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
    static void Check(bool success) { if(!success) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    static IntPtr Open(string name,uint access) {
        IntPtr scm=OpenSCManager(null,null,1);
        if(scm==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try { IntPtr service=OpenService(scm,name,access); if(service==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error()); return service; }
        finally { CloseServiceHandle(scm); }
    }
    public static Policy Read(string name) {
        IntPtr service=Open(name,1), buffer=IntPtr.Zero;
        try {
            uint needed; QueryServiceConfig2(service,2,IntPtr.Zero,0,out needed);
            if(needed<Marshal.SizeOf(typeof(Actions)) || needed>65536) throw new InvalidOperationException("Invalid recovery policy size");
            buffer=Marshal.AllocHGlobal((int)needed); Check(QueryServiceConfig2(service,2,buffer,needed,out needed));
            Actions actions=(Actions)Marshal.PtrToStructure(buffer,typeof(Actions));
            if(actions.Count>1024) throw new InvalidOperationException("Recovery action count exceeds budget");
            Policy p=new Policy { Reset=actions.Reset, Reboot=Marshal.PtrToStringUni(actions.Reboot), Command=Marshal.PtrToStringUni(actions.Command), Types=new uint[actions.Count], Delays=new uint[actions.Count] };
            for(int i=0;i<actions.Count;i++) { p.Types[i]=(uint)Marshal.ReadInt32(actions.Entries,i*8); p.Delays[i]=(uint)Marshal.ReadInt32(actions.Entries,i*8+4); }
            Check(QueryServiceConfig2(service,4,buffer,4,out needed)); p.NonCrash=Marshal.ReadInt32(buffer)!=0;
            return p;
        } finally { if(buffer!=IntPtr.Zero) Marshal.FreeHGlobal(buffer); CloseServiceHandle(service); }
    }
    public static void Write(string name,Policy p) {
        if(p.Types==null || p.Delays==null || p.Types.Length!=p.Delays.Length || p.Types.Length>1024) throw new InvalidOperationException("Invalid recovery policy");
        IntPtr service=Open(name,18), entries=IntPtr.Zero, reboot=IntPtr.Zero, command=IntPtr.Zero, buffer=IntPtr.Zero;
        try {
            entries=Marshal.AllocHGlobal(Math.Max(8,p.Types.Length*8));
            for(int i=0;i<p.Types.Length;i++) { Marshal.WriteInt32(entries,i*8,unchecked((int)p.Types[i])); Marshal.WriteInt32(entries,i*8+4,unchecked((int)p.Delays[i])); }
            reboot=Marshal.StringToHGlobalUni(p.Reboot??""); command=Marshal.StringToHGlobalUni(p.Command??"");
            Actions actions=new Actions {Reset=p.Reset,Reboot=reboot,Command=command,Count=(uint)p.Types.Length,Entries=entries};
            buffer=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Actions))); Marshal.StructureToPtr(actions,buffer,false); Check(ChangeServiceConfig2(service,2,buffer));
            Marshal.WriteInt32(buffer,p.NonCrash?1:0); Check(ChangeServiceConfig2(service,4,buffer));
        } finally { if(buffer!=IntPtr.Zero) Marshal.FreeHGlobal(buffer); if(entries!=IntPtr.Zero) Marshal.FreeHGlobal(entries); if(reboot!=IntPtr.Zero) Marshal.FreeHGlobal(reboot); if(command!=IntPtr.Zero) Marshal.FreeHGlobal(command); CloseServiceHandle(service); }
    }
}
'@
}

function Get-EdrMaintenanceRoot([string]$StateDir) {
    return [IO.Path]::GetFullPath($StateDir).TrimEnd('\') + '.maintenance'
}

function Get-EdrMaintenanceTaskName([string]$Root) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Root.ToLowerInvariant())) }
    finally { $sha.Dispose() }
    return 'EDR Maintenance Recovery-' + ([BitConverter]::ToString($hash).Replace('-','').Substring(0,16))
}

function Set-EdrMaintenanceRecoveryTask([string]$Root, [bool]$Remove) {
    if ($StageOnly) { return }
    $name = Get-EdrMaintenanceTaskName $Root
    $script = Join-Path $Root 'recovery\setup.ps1'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $script + '" -Action Recover -AppDir "' + $AppDir + '" -DataDir "' + $DataDir + '"'
    $existing = $null
    try { $existing = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop }
    catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } }
    $executable = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    if ($existing -and ($existing.Actions.Count -ne 1 -or $existing.Actions[0].Arguments -cne $arguments -or
        $existing.Actions[0].Execute -ine $executable -or $existing.Principal.UserId -notin @('SYSTEM','S-1-5-18') -or
        $existing.Principal.RunLevel -ne 'Highest')) {
        throw 'Maintenance recovery task is owned by another deployment.'
    }
    if ($Remove) {
        if ($existing) { Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false -ErrorAction Stop }
        return
    }
    $directory = Join-Path $Root 'recovery'
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    Copy-Item -LiteralPath $script:MaintenanceSetupSource -Destination $script
    Copy-Item -LiteralPath (Join-Path (Split-Path -Parent $script:MaintenanceSetupSource) 'maintenance.ps1') -Destination (Join-Path $directory 'maintenance.ps1')
    $action = New-ScheduledTaskAction -Execute $executable -Argument $arguments
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::FromMinutes(10)) -MultipleInstances IgnoreNew -StartWhenAvailable
    Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -Settings $settings -User SYSTEM -RunLevel Highest -Force -ErrorAction Stop | Out-Null
}

function Write-EdrMaintenanceJournal([string]$Root, $Journal) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Journal | ConvertTo-Json -Depth 64))
    $pending = Join-Path $Root ('journal-' + [guid]::NewGuid().ToString('N') + '.tmp')
    $stream = [IO.File]::Open($pending,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    $destination = Join-Path $Root 'journal.json'
    if (Test-Path -LiteralPath $destination) { [IO.File]::Replace($pending,$destination,[System.Management.Automation.Language.NullString]::Value) }
    else { [IO.File]::Move($pending,$destination) }
}

function Resolve-EdrMaintenanceFile([string]$Root, [string]$Relative) {
    if (-not $Relative -or $Relative -match '(^[\\/]|[:\x00-\x1f]|(^|[\\/])\.\.?(?:[\\/]|$)|[. ](?:[\\/]|$))') {
        throw 'Invalid deployment manifest path.'
    }
    foreach ($part in ($Relative -split '[\\/]')) {
        if (-not $part -or $part -match '^(?i:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|$)') { throw 'Invalid deployment path component.' }
    }
    $base = [IO.Path]::GetFullPath($Root).TrimEnd('\') + '\'
    $file = [IO.Path]::GetFullPath((Join-Path $Root $Relative))
    if (-not $file.StartsWith($base,[StringComparison]::OrdinalIgnoreCase)) { throw 'Deployment path escaped its root.' }
    Assert-EdrLocalPath $file
    return $file
}

function Get-EdrMaintenanceInventory([string]$ApplicationDir, [string]$ManifestFile) {
    if (-not $ManifestFile) { return @() }
    if (-not (Test-Path -LiteralPath $ManifestFile -PathType Leaf)) { return @() }
    $manifest = Get-Content -LiteralPath $ManifestFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $names = @{}
    $files = @()
    foreach ($entry in @($manifest.files)) {
        $path = [string]$entry.path
        $null = Resolve-EdrMaintenanceFile $ApplicationDir $path
        if ($names.ContainsKey($path) -or $entry.sha256 -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid deployment file inventory.' }
        $names[$path] = $true
        $files += [pscustomobject]@{path=$path;sha256=[string]$entry.sha256}
    }
    if (-not $files.Count) { throw 'Deployment inventory is empty.' }
    return $files
}

function Get-EdrMaintenanceSystemSnapshot([string]$ApplicationDir, [string]$StateDir) {
    if ($StageOnly) { return $null }
    $services = @()
    foreach ($entry in @(@('edrdrv','driver\edrdrv.sys'),@('edr','edr.exe'),@('EDR-Guard','edr_guard.exe'))) {
        $service = Get-EdrOwnedService $entry[0] (Join-Path $ApplicationDir $entry[1])
        if ($service -and $service.State -notin @('Running','Stopped')) { throw 'A service is still transitioning.' }
        $configuration = $null
        if ($service) {
            $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $entry[0]
            $values = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
            $configuration = [ordered]@{start=[int]$values.Start;dependencies=@($values.DependOnService);groups=@($values.DependOnGroup);recovery=$null}
            if ($entry[0] -ne 'edrdrv') {
                Initialize-EdrMaintenanceScm
                $configuration.recovery = [EdrMaintenanceScm]::Read($entry[0])
            }
        }
        $services += [ordered]@{name=$entry[0];image=$entry[1];exists=[bool]$service;running=($service -and $service.State -eq 'Running');configuration=$configuration}
    }
    $task = Get-EdrOwnedConsoleTask $ApplicationDir $StateDir
    $driverContract = if ($services[0].exists) { Get-EdrDriverContract $ApplicationDir } else { $null }
    return [ordered]@{services=$services;driver_contract=$driverContract;console_exists=[bool]$task;console_running=($task -and $task.State -eq 'Running');console_xml=$(if($task){Export-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' -ErrorAction Stop}else{$null})}
}

function Restore-EdrDeletedService([string]$ApplicationDir, [string]$StateDir, $Service, $DriverContract, [string]$StartMode, [string[]]$Dependencies) {
    if ($Service.name -eq 'edr') {
        Install-EdrAgentService $ApplicationDir (Join-Path $StateDir 'config\edr.config.json')
    } elseif ($Service.name -eq 'EDR-Guard') {
        Install-EdrGuardService $ApplicationDir
    } elseif ($Service.name -eq 'edrdrv') {
        if (-not $DriverContract) { throw 'Cannot restore edrdrv without a verified driver contract.' }
        Invoke-EdrSc -Arguments @('create','edrdrv','type=',$DriverContract.ServiceType,'start=',$StartMode,'depend=',(Get-EdrDependencyArgument $Dependencies),'binPath=',('"' + (Join-Path $ApplicationDir 'driver\edrdrv.sys') + '"'))
        if ($DriverContract.IsFilter) { Register-EdrFilterInstances }
    }
}

function Restore-EdrMaintenanceSystem($Journal) {
    if ($Journal.staging) { return }
    $application = [string]$Journal.app_dir
    $state = [string]$Journal.data_dir
    $snapshot = $Journal.system
    foreach ($service in @($snapshot.services)) {
        $owned = Get-EdrOwnedService $service.name (Join-Path $application $service.image)
        if (-not $service.exists -and $owned) {
            Invoke-EdrSc @('delete',$service.name)
        } elseif ($service.exists) {
            $startMode = @('boot','system','auto','demand','disabled')[[int]$service.configuration.start]
            $dependencies = @($service.configuration.dependencies | Where-Object {$_}) + @($service.configuration.groups | Where-Object {$_} | ForEach-Object {'+' + $_})
            if (-not $owned) {
                if ($Journal.operation -eq 'uninstall') {
                    Restore-EdrDeletedService $application $state $service $snapshot.driver_contract $startMode $dependencies
                    $owned = Get-EdrOwnedService $service.name (Join-Path $application $service.image)
                }
                if (-not $owned) { throw ('Original service is missing: ' + $service.name) }
            }
            Invoke-EdrSc @('config',$service.name,'start=',$startMode,'depend=',(Get-EdrDependencyArgument $dependencies))
            if ($service.configuration.recovery) {
                Initialize-EdrMaintenanceScm
                $saved = $service.configuration.recovery
                $policy = New-Object EdrMaintenanceScm+Policy
                $policy.Reset = $saved.Reset; $policy.Reboot = $saved.Reboot; $policy.Command = $saved.Command
                $policy.Types = [uint32[]]@($saved.Types); $policy.Delays = [uint32[]]@($saved.Delays); $policy.NonCrash = [bool]$saved.NonCrash
                [EdrMaintenanceScm]::Write($service.name,$policy)
            }
        }
    }
    $task = Get-EdrOwnedConsoleTask $application $state
    if ($snapshot.console_exists) {
        Register-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' -Xml $snapshot.console_xml -Force -ErrorAction Stop | Out-Null
    } elseif ($task) { Unregister-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' -Confirm:$false -ErrorAction Stop }
    foreach ($name in @('edrdrv','console','edr','EDR-Guard')) {
        if ($name -eq 'console') {
            if ($snapshot.console_running) { Start-ScheduledTask -TaskName 'EDR Local Console' -TaskPath '\' -ErrorAction Stop }
            continue
        }
        $service = @($snapshot.services | Where-Object {$_.name -eq $name})[0]
        if ($service.running) {
            $current = Get-EdrOwnedService $name (Join-Path $application $service.image)
            if (-not $current -or $current.State -ne 'Running') {
                Start-Service -Name $name -ErrorAction Stop
                (Get-Service -Name $name).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
            }
        }
    }
}

function Remove-EdrMaintenanceSnapshot([string]$Root) {
    $expected = Get-EdrMaintenanceRoot $DataDir
    if ([IO.Path]::GetFullPath($Root) -ine $expected) { throw 'Unexpected maintenance cleanup root.' }
    Assert-EdrLocalPath $Root
    Set-EdrMaintenanceRecoveryTask $Root $true
    Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction Stop
}

function Restore-EdrMaintenance([string]$ApplicationDir, [string]$StateDir, [switch]$StartupRecovery) {
    $root = Get-EdrMaintenanceRoot $StateDir
    Assert-EdrLocalPath $root
    $journalFile = Join-Path $root 'journal.json'
    if (-not (Test-Path -LiteralPath $journalFile)) {
        if (Test-Path -LiteralPath $root) { throw 'Maintenance preparation was interrupted; inspect the incomplete snapshot before retry.' }
        return
    }
    $journal = Get-Content -LiteralPath $journalFile -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($journal.version -ne 1 -or $journal.app_dir -ine [IO.Path]::GetFullPath($ApplicationDir) -or
        $journal.data_dir -ine [IO.Path]::GetFullPath($StateDir) -or [bool]$journal.staging -ne [bool]$StageOnly) { throw 'Maintenance journal belongs to a different deployment.' }
    # A deliberate WDM maintenance reboot awaits takeover or explicit Rollback.
    if ($StartupRecovery -and $journal.operation -eq 'wdm_maintenance_reboot' -and
        $journal.phase -eq 'awaiting_reboot') { return }
    if ($journal.phase -eq 'committed') { Remove-EdrMaintenanceSnapshot $root; return }
    if ($journal.phase -eq 'preparing') { Remove-EdrMaintenanceSnapshot $root; return }
    if ($journal.phase -eq 'stopping' -or $journal.phase -eq 'uninstalling' -or $journal.phase -eq 'awaiting_reboot') {
        $journal.phase = 'restoring'
        Write-EdrMaintenanceJournal $root $journal
        Restore-EdrMaintenanceSystem $journal
        $journal.phase = 'committed'
        Write-EdrMaintenanceJournal $root $journal
        Remove-EdrMaintenanceSnapshot $root
        return
    }
    if (-not $StageOnly) {
        # The live service may still own the previous image while replacement
        # has left a partial new file on disk. Use the verified snapshot, never
        # infer loaded-driver semantics from that partially replaced path.
        $driverContract = $journal.system.driver_contract
        if (-not $driverContract -and (Get-EdrOwnedService 'edrdrv' (Join-Path $ApplicationDir 'driver\edrdrv.sys'))) {
            $driverContract = Get-EdrDriverContract $ApplicationDir (Join-Path $root 'incoming-driver.sys') (Join-Path $root 'incoming-manifest.json')
        }
        Stop-EdrDeploymentForMaintenance $ApplicationDir $StateDir $driverContract
    }
    $journal.phase = 'restoring'
    Write-EdrMaintenanceJournal $root $journal
    $old = @{}
    $incoming = @{}
    foreach ($entry in @($journal.new_files)) { $incoming[$entry.path] = $entry }
    foreach ($entry in @($journal.old_files)) {
        $backup = Resolve-EdrMaintenanceFile (Join-Path $root 'payload') $entry.path
        if ((Get-FileHash -LiteralPath $backup).Hash -ine $entry.sha256) { throw 'Maintenance backup hash mismatch.' }
        $old[$entry.path] = $entry
        # A failed copy can leave arbitrary partial bytes at a journal-owned
        # destination. Recovery trusts the protected, hashed backup instead.
        $null = Resolve-EdrMaintenanceFile $ApplicationDir $entry.path
    }
    foreach ($entry in @($journal.new_files)) {
        $file = Resolve-EdrMaintenanceFile $ApplicationDir $entry.path
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
        if (-not $old.ContainsKey($entry.path)) { Remove-Item -LiteralPath $file -Force -ErrorAction Stop }
    }
    foreach ($entry in @($journal.old_files)) {
        $source = Resolve-EdrMaintenanceFile (Join-Path $root 'payload') $entry.path
        $file = Resolve-EdrMaintenanceFile $ApplicationDir $entry.path
        New-Item -ItemType Directory -Path (Split-Path -Parent $file) -Force | Out-Null
        Copy-Item -LiteralPath $source -Destination $file -Force
        if ((Get-FileHash -LiteralPath $file).Hash -ine $entry.sha256) { throw 'Restored payload does not match the saved hash.' }
    }
    foreach ($entry in @($journal.state_files)) {
        $source = Resolve-EdrMaintenanceFile (Join-Path $root 'state') $entry.path
        if ((Get-FileHash -LiteralPath $source).Hash -ine $entry.sha256) { throw 'Maintenance configuration backup hash mismatch.' }
        Copy-Item -LiteralPath $source -Destination (Resolve-EdrMaintenanceFile $StateDir $entry.path) -Force
    }
    if (-not $journal.had_marker -and (Test-Path -LiteralPath $StateDir -PathType Container)) {
        Write-EdrJson (Join-Path $StateDir 'installation.json') ([ordered]@{version=1;app_dir=[IO.Path]::GetFullPath($ApplicationDir);console=$false;driver=$false;staging=[bool]$StageOnly})
    }
    Restore-EdrMaintenanceSystem $journal
    $journal.phase = 'committed'
    Write-EdrMaintenanceJournal $root $journal
    Remove-EdrMaintenanceSnapshot $root
}

function Get-EdrPreparedRebootSnapshot([string]$ApplicationDir, [string]$StateDir) {
    $root = Get-EdrMaintenanceRoot $StateDir
    Assert-EdrLocalPath $root
    $journalFile = Join-Path $root 'journal.json'
    if (-not (Test-Path -LiteralPath $journalFile)) { return $null }
    $journal = Get-Content -LiteralPath $journalFile -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($journal.version -ne 1 -or $journal.app_dir -ine [IO.Path]::GetFullPath($ApplicationDir) -or
        $journal.data_dir -ine [IO.Path]::GetFullPath($StateDir) -or [bool]$journal.staging -ne [bool]$StageOnly) {
        return $null
    }
    if ($journal.operation -ne 'wdm_maintenance_reboot' -or $journal.phase -ne 'awaiting_reboot') { return $null }
    if (-not $StageOnly) {
        $driverSvc = Get-EdrOwnedService 'edrdrv' (Join-Path $ApplicationDir 'driver\edrdrv.sys')
        if ($driverSvc -and $driverSvc.State -ne 'Stopped') {
            throw 'The loaded WDM driver requires maintenance reboot before replacement or removal.'
        }
    }
    return $journal
}

function New-EdrMaintenanceRootDirectory([string]$Root) {
    Assert-EdrLocalPath $Root
    if (Test-Path -LiteralPath $Root) { throw 'Maintenance snapshot root already exists.' }
    if ($StageOnly) { New-Item -ItemType Directory -Path $Root -ErrorAction Stop | Out-Null }
    else {
        # Apply the DACL at creation, before an unprivileged process can add
        # children that retain a separate owner or explicit access grants.
        $security = New-Object Security.AccessControl.DirectorySecurity
        $security.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [IO.Directory]::CreateDirectory($Root,$security) | Out-Null
        Assert-EdrLocalPath $Root
        $actual = Get-Acl -LiteralPath $Root
        if ($actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or
            -not $actual.AreAccessRulesProtected -or @(Get-ChildItem -LiteralPath $Root -Force).Count -ne 0) {
            throw 'Maintenance backup root ownership or ACL verification failed.'
        }
    }
}

function Backup-EdrMaintenanceStateFiles([string]$Root, [string]$StateDir) {
    $stateFiles = @()
    foreach ($relative in @('installation.json','config\edr.config.json')) {
        $source = Resolve-EdrMaintenanceFile $StateDir $relative
        if (Test-Path -LiteralPath $source -PathType Leaf) {
            $backup = Resolve-EdrMaintenanceFile (Join-Path $Root 'state') $relative
            New-Item -ItemType Directory -Path (Split-Path -Parent $backup) -Force | Out-Null
            Copy-Item -LiteralPath $source -Destination $backup
            $stateFiles += [pscustomobject]@{path=$relative;sha256=(Get-FileHash -LiteralPath $backup).Hash.ToLowerInvariant()}
        }
    }
    return $stateFiles
}

function Start-EdrUninstallMaintenance([string]$ApplicationDir, [string]$StateDir) {
    $prepared = Get-EdrPreparedRebootSnapshot $ApplicationDir $StateDir
    if (-not $prepared) { Restore-EdrMaintenance $ApplicationDir $StateDir }
    $null = Read-EdrMarker $StateDir $ApplicationDir
    $snapshot = Get-EdrMaintenanceSystemSnapshot $ApplicationDir $StateDir
    if ($prepared) { $snapshot = $prepared.system }
    $root = Get-EdrMaintenanceRoot $StateDir
    if (-not $prepared) {
        New-EdrMaintenanceRootDirectory $root
        Write-EdrMaintenanceJournal $root ([ordered]@{version=1;operation='uninstall';phase='preparing';app_dir=[IO.Path]::GetFullPath($ApplicationDir);data_dir=[IO.Path]::GetFullPath($StateDir);staging=[bool]$StageOnly})
    }
    if ($prepared) { $stateFiles = @($prepared.state_files) }
    else { $stateFiles = @(Backup-EdrMaintenanceStateFiles $root $StateDir) }
    $journal = [ordered]@{version=1;operation='uninstall';phase='uninstalling';app_dir=[IO.Path]::GetFullPath($ApplicationDir);data_dir=[IO.Path]::GetFullPath($StateDir);staging=[bool]$StageOnly;had_marker=(Test-Path -LiteralPath (Join-Path $StateDir 'installation.json'));old_files=@();new_files=@();state_files=$stateFiles;system=$snapshot}
    Write-EdrMaintenanceJournal $root $journal
    if (-not $prepared) { Set-EdrMaintenanceRecoveryTask $root $false }
}

function Start-EdrWdmMaintenanceReboot([string]$ApplicationDir, [string]$StateDir) {
    Restore-EdrMaintenance $ApplicationDir $StateDir
    $installed = Read-EdrMarker $StateDir $ApplicationDir
    if (-not $installed -or -not $installed.driver) {
        throw 'WDM maintenance reboot requires an installed EDR driver component.'
    }
    $snapshot = Get-EdrMaintenanceSystemSnapshot $ApplicationDir $StateDir
    if (-not $StageOnly) {
        $driverSvc = Get-EdrOwnedService 'edrdrv' (Join-Path $ApplicationDir 'driver\edrdrv.sys')
        if (-not $driverSvc) { throw 'Installed driver service edrdrv was not found.' }
        $contract = Get-EdrDriverContract $ApplicationDir
        Assert-EdrDriverServiceContract $contract
        if ($contract.IsFilter) {
            throw 'Minifilter variants support runtime unload and do not require WDM maintenance reboot preparation.'
        }
    }
    $root = Get-EdrMaintenanceRoot $StateDir
    New-EdrMaintenanceRootDirectory $root
    Write-EdrMaintenanceJournal $root ([ordered]@{version=1;operation='wdm_maintenance_reboot';phase='preparing';app_dir=[IO.Path]::GetFullPath($ApplicationDir);data_dir=[IO.Path]::GetFullPath($StateDir);staging=[bool]$StageOnly})
    $stateFiles = @(Backup-EdrMaintenanceStateFiles $root $StateDir)
    $journal = [ordered]@{version=1;operation='wdm_maintenance_reboot';phase='stopping';app_dir=[IO.Path]::GetFullPath($ApplicationDir);data_dir=[IO.Path]::GetFullPath($StateDir);staging=[bool]$StageOnly;had_marker=(Test-Path -LiteralPath (Join-Path $StateDir 'installation.json'));old_files=@();new_files=@();state_files=$stateFiles;system=$snapshot}
    Write-EdrMaintenanceJournal $root $journal
    Set-EdrMaintenanceRecoveryTask $root $false
}

function Start-EdrMaintenance([string]$ApplicationDir, [string]$StateDir, [string]$IncomingManifest) {
    $prepared = Get-EdrPreparedRebootSnapshot $ApplicationDir $StateDir
    if (-not $prepared) { Restore-EdrMaintenance $ApplicationDir $StateDir }
    $installed = Read-EdrMarker $StateDir $ApplicationDir
    $snapshot = Get-EdrMaintenanceSystemSnapshot $ApplicationDir $StateDir
    if ($prepared) { $snapshot = $prepared.system }
    $root = Get-EdrMaintenanceRoot $StateDir
    if (-not $prepared) {
        New-EdrMaintenanceRootDirectory $root
        Write-EdrMaintenanceJournal $root ([ordered]@{version=1;operation='install';phase='preparing';app_dir=[IO.Path]::GetFullPath($ApplicationDir);data_dir=[IO.Path]::GetFullPath($StateDir);staging=[bool]$StageOnly})
    }
    $oldFiles = @(Get-EdrMaintenanceInventory $ApplicationDir (Join-Path $ApplicationDir 'payload-manifest.json'))
    if (Test-Path -LiteralPath (Join-Path $ApplicationDir 'payload-manifest.json')) {
        $oldFiles += [pscustomobject]@{path='payload-manifest.json';sha256=(Get-FileHash (Join-Path $ApplicationDir 'payload-manifest.json')).Hash.ToLowerInvariant()}
        foreach ($file in @(Get-ChildItem -LiteralPath $ApplicationDir -File | Where-Object {$_.Name -match '^unins[0-9]+\.(exe|dat|msg)$'})) {
            $null = Resolve-EdrMaintenanceFile $ApplicationDir $file.Name
            $oldFiles += [pscustomobject]@{path=$file.Name;sha256=(Get-FileHash -LiteralPath $file.FullName).Hash.ToLowerInvariant()}
        }
    }
    $newFiles = @(Get-EdrMaintenanceInventory $ApplicationDir $IncomingManifest)
    if ($IncomingManifest) {
        $newFiles += [pscustomobject]@{path='payload-manifest.json';sha256=(Get-FileHash -LiteralPath $IncomingManifest).Hash.ToLowerInvariant()}
    }
    $ownedPaths = @{}
    foreach ($entry in $oldFiles) { $ownedPaths[$entry.path] = $true }
    foreach ($entry in $newFiles) {
        $destination = Resolve-EdrMaintenanceFile $ApplicationDir $entry.path
        if ((Test-Path -LiteralPath $destination) -and -not $ownedPaths.ContainsKey($entry.path)) {
            throw ('Incoming payload would overwrite an unowned path: ' + $entry.path)
        }
    }
    foreach ($entry in $oldFiles) {
        $source = Resolve-EdrMaintenanceFile $ApplicationDir $entry.path
        # Payload manifests describe all selectable components. A minimal
        # installation legitimately has no console/runtime or driver files.
        if (-not (Test-Path -LiteralPath $source -PathType Leaf) -and
            (($entry.path -match '^(console|runtime)[\\/]' -and -not $installed.console) -or
             ($entry.path -match '^driver[\\/]' -and -not $installed.driver))) { continue }
        if ((Get-FileHash -LiteralPath $source).Hash -ine $entry.sha256) { throw 'Installed payload differs from its manifest; repair before maintenance.' }
        $backup = Resolve-EdrMaintenanceFile (Join-Path $root 'payload') $entry.path
        New-Item -ItemType Directory -Path (Split-Path -Parent $backup) -Force | Out-Null
        Copy-Item -LiteralPath $source -Destination $backup
    }
    $oldFiles = @($oldFiles | Where-Object { Test-Path -LiteralPath (Resolve-EdrMaintenanceFile (Join-Path $root 'payload') $_.path) -PathType Leaf })
    if ($IncomingManifest) { Copy-Item -LiteralPath $IncomingManifest -Destination (Join-Path $root 'incoming-manifest.json') }
    if ($DriverFile) { Copy-Item -LiteralPath $DriverFile -Destination (Join-Path $root 'incoming-driver.sys') }
    if ($prepared) { $stateFiles = @($prepared.state_files) }
    else { $stateFiles = @(Backup-EdrMaintenanceStateFiles $root $StateDir) }
    $journal = [ordered]@{version=1;operation='install';phase='prepared';app_dir=[IO.Path]::GetFullPath($ApplicationDir);data_dir=[IO.Path]::GetFullPath($StateDir);staging=[bool]$StageOnly;had_marker=(Test-Path -LiteralPath (Join-Path $StateDir 'installation.json'));old_files=$oldFiles;new_files=$newFiles;state_files=$stateFiles;system=$snapshot}
    Write-EdrMaintenanceJournal $root $journal
    if (-not $prepared) { Set-EdrMaintenanceRecoveryTask $root $false }
}
