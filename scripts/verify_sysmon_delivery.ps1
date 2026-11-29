[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ProbeExe,
    [Parameter(Mandatory=$true)][string]$RulesPath,
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [ValidateRange(1,60)][int]$DurationSeconds = 15,
    [string]$TriggerExe,
    [ValidateRange(1,300)][int]$TriggerTimeoutSeconds = 30,
    [ValidateRange(5,120)][int]$ReadyTimeoutSeconds = 20
)
$ErrorActionPreference = 'Stop'

function Get-Sysmon9Snapshot {
    param([datetime]$SinceUtc,[datetime]$UntilUtc,[int]$MaxEvents=2000)
    try {
        $items = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=9; StartTime=$SinceUtc.ToLocalTime(); EndTime=$UntilUtc.ToLocalTime()} -MaxEvents $MaxEvents -ErrorAction Stop)
        $records = @()
        foreach ($item in $items) {
            $xml = [xml]$item.ToXml()
            $eventData = @{}
            foreach ($node in @($xml.Event.EventData.Data)) { if ($node.Name) { $eventData[[string]$node.Name] = [string]$node.'#text' } }
            $records += [pscustomobject]@{ utc=$item.TimeCreated.ToUniversalTime().ToString('o'); record_id=[uint64]$item.RecordId; event_id=[int]$item.Id; process_guid=$eventData['ProcessGuid']; process_id=$eventData['ProcessId']; image=$eventData['Image']; device=$eventData['Device']; source=$eventData['SourceImage']; native_xml=$item.ToXml() }
        }
        return [pscustomobject]@{ ok=$true; count=$records.Count; truncated=($records.Count -ge $MaxEvents); records=$records; error=$null }
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return [pscustomobject]@{ ok=$true; count=0; truncated=$false; records=@(); error=$null } }
        return [pscustomobject]@{ ok=$false; count=$null; records=@(); error=$_.Exception.Message }
    }
}
function Get-LogClearSnapshot {
    param([datetime]$SinceUtc,[datetime]$UntilUtc)
    $results = @()
    foreach ($spec in @(@{Name='System'; Id=104},@{Name='Security'; Id=1102})) {
        try {
            $items = @(Get-WinEvent -FilterHashtable @{LogName=$spec.Name; Id=$spec.Id; StartTime=$SinceUtc.ToLocalTime(); EndTime=$UntilUtc.ToLocalTime()} -MaxEvents 20 -ErrorAction Stop)
            $rows = @($items | ForEach-Object { [pscustomobject]@{ log=$spec.Name; event_id=$_.Id; record_id=[uint64]$_.RecordId; utc=$_.TimeCreated.ToUniversalTime().ToString('o'); native_xml=$_.ToXml() } })
            $results += [pscustomobject]@{ log=$spec.Name; ok=$true; count=$rows.Count; truncated=($rows.Count -ge 20); events=$rows; error=$null }
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $results += [pscustomobject]@{ log=$spec.Name; ok=$true; count=0; truncated=$false; events=@(); error=$null } }
            else { $results += [pscustomobject]@{ log=$spec.Name; ok=$false; count=$null; events=@(); error=$_.Exception.Message } }
        }
    }
    return $results
}
function Get-ChannelSnapshot {
    try {
        $item = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction Stop
        if (-not $item.LogFilePath) { throw 'Sysmon log file identity is unavailable' }
        $file = Get-Item -LiteralPath ([Environment]::ExpandEnvironmentVariables($item.LogFilePath)) -Force -ErrorAction Stop
        if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Sysmon log file is not a regular file' }
        return [pscustomobject]@{ ok=$true; log_name=$item.LogName; enabled=$item.IsEnabled; record_count=$item.RecordCount; oldest_record=$item.OldestRecordNumber; file_created_utc=$file.CreationTimeUtc.ToString('o'); last_write_utc=$(if($item.LastWriteTime){$item.LastWriteTime.ToUniversalTime().ToString('o')}else{$null}); mode=$item.LogMode; maximum_size_bytes=$item.MaximumSizeInBytes; error=$null }
    } catch { return [pscustomobject]@{ ok=$false; log_name='Microsoft-Windows-Sysmon/Operational'; enabled=$false; error=$_.Exception.Message } }
}
function Test-SysmonGeneration {
    param([object[]]$Channels, [object[]]$ClearEvidence)
    foreach ($entry in @($ClearEvidence)) {
        if (-not $entry.ok -or $entry.truncated) {
            return [pscustomobject]@{ok=$false;reason='log_clear_evidence_unavailable'}
        }
        foreach ($record in @($entry.events)) {
            if ($record.log -ne 'System' -or [int]$record.event_id -ne 104) { continue }
            try {
                $xml = [xml]$record.native_xml
                # System/Channel names the log carrying event 104. The
                # cleared target is a separate UserData/EventData field.
                $nodes = @($xml.SelectNodes("//*[local-name()='UserData']//*[local-name()='Channel'] | //*[local-name()='EventData']/*[local-name()='Data' and @Name='Channel']"))
                if ($nodes.Count -ne 1 -or -not $nodes[0].InnerText) {
                    return [pscustomobject]@{ok=$false;reason='log_clear_channel_ambiguous'}
                }
                if ($nodes[0].InnerText -in @('Microsoft-Windows-Sysmon/Operational','System')) {
                    return [pscustomobject]@{ok=$false;reason='channel_generation_changed'}
                }
            } catch { return [pscustomobject]@{ok=$false;reason='log_clear_xml_unreadable'} }
        }
    }
    $previous = $null
    foreach ($channel in @($Channels)) {
        if (-not $channel.ok -or -not $channel.enabled -or $null -eq $channel.record_count -or
            -not $channel.file_created_utc -or ([long]$channel.record_count -gt 0 -and $null -eq $channel.oldest_record)) {
            return [pscustomobject]@{ok=$false;reason='channel_generation_unavailable'}
        }
        if ($previous -and ($channel.file_created_utc -cne $previous.file_created_utc -or
            ([long]$previous.record_count -gt 0 -and ([long]$channel.record_count -eq 0 -or
                [decimal]$channel.oldest_record -lt [decimal]$previous.oldest_record -or
                ([decimal]$channel.oldest_record + [decimal]$channel.record_count) -lt
                    ([decimal]$previous.oldest_record + [decimal]$previous.record_count))))) {
            return [pscustomobject]@{ok=$false;reason='channel_generation_changed'}
        }
        $previous = $channel
    }
    return [pscustomobject]@{ok=$true;reason='no_generation_change_observed'}
}
function Get-ProcessSnapshot {
    try {
        $items = @(Get-Process -ErrorAction Stop | Where-Object { $_.ProcessName -match '^(edr|edr_sysmon_live_probe)' })
        $rows = @($items | ForEach-Object { [pscustomobject]@{ name=$_.ProcessName; pid=$_.Id; path=$_.Path; started_utc=$(if($_.StartTime){$_.StartTime.ToUniversalTime().ToString('o')}else{$null}) } })
        return [pscustomobject]@{ ok=$true; count=$rows.Count; processes=$rows; error=$null }
    } catch { return [pscustomobject]@{ ok=$false; count=$null; processes=@(); error=$_.Exception.Message } }
}
function Read-ChildExitStatus {
    param([System.Diagnostics.Process]$Process)
    if ($null -eq $Process) { return [pscustomobject]@{ available=$false; code=$null; error='process_not_started' } }
    try {
        $Process.Refresh()
        if (-not $Process.HasExited) { return [pscustomobject]@{ available=$false; code=$null; error='process_still_running' } }
        $exitCode = $Process.ExitCode
        if ($null -eq $exitCode) { return [pscustomobject]@{ available=$false; code=$null; error='exit_code_unavailable' } }
        return [pscustomobject]@{ available=$true; code=[int]$exitCode; error=$null }
    } catch {
        return [pscustomobject]@{ available=$false; code=$null; error=$_.Exception.Message }
    }
}
function Get-SysmonRecordOverlap {
    param(
        [object[]]$NativeRecords,
        [object[]]$CallbackRecords,
        [object[]]$ProductionTrace,
        [uint32]$TriggerPid = 0
    )
    $nativeById = @{}
    foreach ($record in @($NativeRecords)) {
        if ([int]$record.event_id -eq 9 -and $null -ne $record.record_id) {
            $nativeById[[string]$record.record_id] = $record
        }
    }
    $callbackById = @{}
    foreach ($record in @($CallbackRecords)) {
        if ($record.action -eq 'deliver' -and [int]$record.event_id -eq 9 -and $record.record_id_exact -is [string]) {
            $callbackById[$record.record_id_exact] = $record
        }
    }
    $productionById = @{}
    foreach ($record in @($ProductionTrace)) {
        if ($record.component -eq 'edr-sysmon' -and $record.stage -eq 'bus' -and
            $record.success -eq $true -and [int]$record.event_id -eq 9 -and
            $record.record_id_exact -is [string]) {
            $productionById[$record.record_id_exact] = $record
        }
    }
    $common = @()
    foreach ($recordId in $nativeById.Keys) {
        if (-not $callbackById.ContainsKey($recordId) -or -not $productionById.ContainsKey($recordId)) { continue }
        $native = $nativeById[$recordId]
        $triggerMatch = ($TriggerPid -eq 0) -or ([string]$native.process_id -eq [string]$TriggerPid)
        if ($triggerMatch) {
            $common += [pscustomobject]@{
                record_id=[uint64]$recordId; process_id=$native.process_id
                callback=$callbackById[$recordId]; production_trace=$productionById[$recordId]
                trigger_pid_match=$triggerMatch
            }
        }
    }
    return [pscustomobject]@{
        matched=($common.Count -gt 0); trigger_pid=$TriggerPid
        common_record_ids=@($common | ForEach-Object { $_.record_id })
        records=$common
    }
}

$probe = (Resolve-Path -LiteralPath $ProbeExe).Path
$rules = (Resolve-Path -LiteralPath $RulesPath).Path
if (-not (Test-Path -LiteralPath $OutputDirectory)) { New-Item -ItemType Directory -Path $OutputDirectory | Out-Null }
$outDir = (Resolve-Path -LiteralPath $OutputDirectory).Path
if (@(Get-ChildItem -LiteralPath $outDir -Force).Count -ne 0) { throw "Output directory must be empty: $outDir" }
if ($TriggerExe) { $trigger = (Resolve-Path -LiteralPath $TriggerExe).Path } else { $trigger = $null }

$stdoutPath = Join-Path $outDir 'probe.stdout.txt'
$stderrPath = Join-Path $outDir 'probe.stderr.txt'
$artifactDirectory = Join-Path $outDir 'artifacts'
New-Item -ItemType Directory -Path $artifactDirectory | Out-Null
$triggerStdoutPath = Join-Path $outDir 'trigger.stdout.txt'
$triggerStderrPath = Join-Path $outDir 'trigger.stderr.txt'
$runnerPath = Join-Path $outDir 'runner.json'
$startedUtc = [datetime]::UtcNow
$before = Get-Sysmon9Snapshot -SinceUtc $startedUtc.AddMinutes(-10) -UntilUtc $startedUtc -MaxEvents 1
$channelBefore = Get-ChannelSnapshot
$probeProcess = $null
$triggerProcess = $null
$triggerExitCode = $null
$triggerTimedOut = $false
$triggerBefore = $null
$probeExitCode = $null
$probeExitStatus = [pscustomobject]@{ available=$false; code=$null; error='process_not_started' }
$triggerExitStatus = [pscustomobject]@{ available=$false; code=$null; error='process_not_started' }
$probeTimedOut = $false
$probeProcessHandle = $null
$triggerProcessHandle = $null
$ready = $false
$readinessError = $null
$triggerStartUtc = $null
$triggerEndUtc = $null
$probeReadyRecord = $null
$probeSummary = $null
$channel = $null
$processesReady = $null
$result = 'failed'
$runError = $null
try {
    $probeArgs = '"{0}" "{1}" {2}' -f $rules, $artifactDirectory, $DurationSeconds
    $probeProcess = Start-Process -FilePath $probe -ArgumentList $probeArgs -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath
    $probeProcessHandle = $probeProcess.Handle
    $readyDeadline = [datetime]::UtcNow.AddSeconds($ReadyTimeoutSeconds)
    while ([datetime]::UtcNow -lt $readyDeadline) {
        if (Test-Path -LiteralPath $stdoutPath) {
            try { $stdoutLines = @(Get-Content -LiteralPath $stdoutPath -ErrorAction Stop) }
            catch { $runError = 'stdout_read_error: ' + $stdoutPath + ': ' + $_.Exception.Message; $readinessError = 'stdout_read_error'; break }
            foreach ($line in $stdoutLines) {
                if ($line.StartsWith('READY ')) {
                    try {
                        $probeReadyRecord = $line.Substring(6) | ConvertFrom-Json
                        $ready = [bool]$probeReadyRecord.push_ready -and [bool]$probeReadyRecord.pull_ready
                    } catch { $runError = 'ready_record_invalid: ' + $_.Exception.Message }
                    if ($ready) { break }
                }
            }
        }
        if ($ready) { break }
        if ($probeProcess.HasExited) { break }
        Start-Sleep -Milliseconds 200
    }
    $readyUtc = [datetime]::UtcNow
    if (-not $ready) {
        if ($probeProcess.HasExited) {
            if (-not $readinessError) { $readinessError = 'probe_exited_before_ready' }
            $probeExitStatus = Read-ChildExitStatus -Process $probeProcess
            $probeExitCode = $probeExitStatus.code
        } else {
            if (-not $readinessError) {
                $readinessError = 'readiness_timeout'
                $probeTimedOut = $true
                $runError = $readinessError
            }
            $probeProcess.Kill()
            if (-not $probeProcess.WaitForExit(5000)) {
                $probeProcess.Kill()
                [void]$probeProcess.WaitForExit(5000)
            }
            $probeExitStatus = Read-ChildExitStatus -Process $probeProcess
            $probeExitCode = $probeExitStatus.code
        }
    }
    if ($ready) {
        $channel = Get-ChannelSnapshot
        $processesReady = Get-ProcessSnapshot
        $triggerBoundaryUtc = [datetime]::UtcNow
        $triggerBefore = Get-Sysmon9Snapshot -SinceUtc $readyUtc -UntilUtc $triggerBoundaryUtc
        if ($trigger) {
            $triggerStartUtc = [datetime]::UtcNow
            try {
                $triggerProcess = Start-Process -FilePath $trigger -PassThru -WindowStyle Hidden -RedirectStandardOutput $triggerStdoutPath -RedirectStandardError $triggerStderrPath
                $triggerProcessHandle = $triggerProcess.Handle
                if (-not $triggerProcess.WaitForExit($TriggerTimeoutSeconds * 1000)) { $triggerTimedOut = $true; $triggerProcess.Kill() }
                $triggerExitStatus = Read-ChildExitStatus -Process $triggerProcess
                $triggerExitCode = $triggerExitStatus.code
            } catch { $runError = 'trigger_start_or_wait: ' + $_.Exception.Message }
            $triggerEndUtc = [datetime]::UtcNow
        }
        if (-not $probeProcess.WaitForExit(($DurationSeconds + 20) * 1000)) {
            $probeTimedOut = $true
            $runError = 'probe_timeout'
            $probeProcess.Kill()
            [void]$probeProcess.WaitForExit(5000)
        }
    }
    if ($probeProcess -and $probeProcess.HasExited) {
        $probeExitStatus = Read-ChildExitStatus -Process $probeProcess
        $probeExitCode = $probeExitStatus.code
    }
    $finishedUtc = [datetime]::UtcNow
    $probeSummaryPath = Join-Path $artifactDirectory 'summary.json'
    if (Test-Path -LiteralPath $probeSummaryPath) {
        try { $probeSummary = Get-Content -LiteralPath $probeSummaryPath -Raw | ConvertFrom-Json }
        catch { $runError = 'probe_summary_invalid: ' + $_.Exception.Message }
    }
    $probeWindowStart = if ($probeReadyRecord) { [datetime]::Parse($probeReadyRecord.utc).ToUniversalTime() } else { $null }
    $probeWindowEnd = if ($probeSummary -and $probeSummary.finished_utc) { [datetime]::Parse($probeSummary.finished_utc).ToUniversalTime() } else { $null }
    if ($probeWindowStart -and $probeWindowEnd) {
        $after = Get-Sysmon9Snapshot -SinceUtc $probeWindowStart -UntilUtc $probeWindowEnd
    } else {
        $after = [pscustomobject]@{ ok=$false; count=$null; truncated=$false; records=@(); error='probe window bounds unavailable' }
    }
    $channelAfter = Get-ChannelSnapshot
    $logClearBefore = Get-LogClearSnapshot -SinceUtc $startedUtc.AddHours(-1) -UntilUtc $startedUtc
    $logClearAfter = Get-LogClearSnapshot -SinceUtc $startedUtc -UntilUtc $finishedUtc
    $triggerBaseline = $before
    $baselineMax = [uint64]0; foreach ($record in @($triggerBaseline.records)) { if ([uint64]$record.record_id -gt $baselineMax) { $baselineMax = [uint64]$record.record_id } }
    $newEvent9 = @($after.records | Where-Object { [uint64]$_.record_id -gt $baselineMax })
    $callbackRecords = @()
    $callbackPath = Join-Path $artifactDirectory 'callback.jsonl'
    if (Test-Path -LiteralPath $callbackPath) {
        try {
            foreach ($line in @(Get-Content -LiteralPath $callbackPath -ErrorAction Stop)) {
                try { $callbackRecords += ($line | ConvertFrom-Json) } catch { $runError = 'callback_jsonl_invalid: ' + $callbackPath + ': ' + $_.Exception.Message }
            }
        } catch { $runError = 'callback_read_error: ' + $callbackPath + ': ' + $_.Exception.Message }
    }
    $productionTrace = @()
    if (Test-Path -LiteralPath $stderrPath) {
        try {
            foreach ($line in @(Get-Content -LiteralPath $stderrPath -ErrorAction Stop)) {
                if (-not $line.StartsWith('{')) { continue }
                try { $productionTrace += ($line | ConvertFrom-Json) } catch { $runError = 'production_trace_invalid: ' + $stderrPath + ': ' + $_.Exception.Message }
            }
        } catch { $runError = 'production_trace_read_error: ' + $stderrPath + ': ' + $_.Exception.Message }
    }
    $overlapNativeRecords = $newEvent9
    if ($triggerProcess -and $triggerStartUtc -and $triggerEndUtc) {
        $overlapNativeRecords = @($newEvent9 | Where-Object {
            $eventUtc = [datetime]::Parse($_.utc).ToUniversalTime()
            $eventUtc -ge $triggerStartUtc -and $eventUtc -le $triggerEndUtc -and
            [string]$_.process_id -eq [string]$triggerProcess.Id
        })
    }
    $overlap = Get-SysmonRecordOverlap -NativeRecords $overlapNativeRecords -CallbackRecords $callbackRecords -ProductionTrace $productionTrace -TriggerPid $(if($triggerProcess){[uint32]$triggerProcess.Id}else{[uint32]0})
    $persistedAlertIds = @{}
    $alertPath = Join-Path $artifactDirectory 'alerts.jsonl'
    if (Test-Path -LiteralPath $alertPath -PathType Leaf) {
        try {
            foreach ($line in (Get-Content -LiteralPath $alertPath -Encoding UTF8 -ErrorAction Stop)) {
                $alert = ConvertFrom-Json -InputObject $line -ErrorAction Stop
                if ($alert.rule -ceq 'EDR-544' -and $alert.fields.sysmon_event_id -ceq '9' -and
                    $alert.fields.sysmon_channel -ceq 'Microsoft-Windows-Sysmon/Operational' -and
                    $alert.fields.sysmon_record_id -is [string] -and $alert.fields.sysmon_record_id -cmatch '^[1-9][0-9]{0,19}$') {
                    $persistedAlertIds[$alert.fields.sysmon_record_id] = $true
                }
            }
        } catch { $runError = 'alert_evidence_invalid: ' + $_.Exception.Message }
    }
    $matchedAlertIds = @($overlap.common_record_ids | ForEach-Object { [string]$_ } |
        Where-Object { $persistedAlertIds.ContainsKey($_) })
    $triggerProcessMatches = @(); if ($triggerProcess) { $triggerProcessMatches = $overlapNativeRecords }
    $logClearReadOk = @($logClearBefore | Where-Object { -not $_.ok -or $_.truncated }).Count -eq 0 -and @($logClearAfter | Where-Object { -not $_.ok -or $_.truncated }).Count -eq 0
    $generation = Test-SysmonGeneration -Channels @($channelBefore,$channel,$channelAfter) -ClearEvidence $logClearAfter
    $queryOk = $before.ok -and $after.ok -and $triggerBaseline.ok -and $channelBefore.ok -and $channelBefore.enabled -and $channel.ok -and $channel.enabled -and $channelAfter.ok -and $channelAfter.enabled -and -not $after.truncated -and $logClearReadOk -and $generation.ok -and -not $runError
    $triggerOk = (-not $trigger) -or ($triggerProcess -and -not $triggerTimedOut -and $triggerExitCode -eq 0 -and -not $runError -and $triggerProcessMatches.Count -gt 0)
    if ($ready -and -not $runError -and $probeExitCode -eq 0 -and $queryOk -and $triggerOk -and $matchedAlertIds.Count -gt 0 -and $probeSummary -and $probeSummary.collection_ok -and $probeSummary.rule_ok) { $result = 'completed' }
    elseif (-not $queryOk -or ($trigger -and -not $triggerProcess)) { $result = 'inconclusive' }
    $summary = [pscustomobject]@{
        result=$result; started_utc=$startedUtc.ToString('o'); ready=$ready; readiness_error=$readinessError; ready_utc=$(if($probeWindowStart){$probeWindowStart.ToString('o')}else{$null}); probe_window_end_utc=$(if($probeWindowEnd){$probeWindowEnd.ToString('o')}else{$null});
        probe_pid=$(if($probeProcess){$probeProcess.Id}else{$null}); probe_exit_code=$probeExitCode; probe_exit_code_available=$probeExitStatus.available; probe_exit_code_error=$probeExitStatus.error; probe_timed_out=$probeTimedOut; run_error=$runError; trigger_path=$trigger;
        trigger_pid=$(if($triggerProcess){$triggerProcess.Id}else{$null}); trigger_start_utc=$(if($triggerStartUtc){$triggerStartUtc.ToString('o')}else{$null});
        trigger_end_utc=$(if($triggerEndUtc){$triggerEndUtc.ToString('o')}else{$null}); trigger_exit_code=$triggerExitCode; trigger_exit_code_available=$triggerExitStatus.available; trigger_exit_code_error=$triggerExitStatus.error; trigger_timed_out=$triggerTimedOut;
        trigger_stdout_path=$(if($trigger){$triggerStdoutPath}else{$null}); trigger_stderr_path=$(if($trigger){$triggerStderrPath}else{$null});
        sysmon_channel_before=$channelBefore; sysmon_channel_at_ready=$channel; sysmon_channel_after=$channelAfter; log_clear_events_before=$logClearBefore; log_clear_events_during=$logClearAfter; processes_at_ready=$processesReady; processes_after=Get-ProcessSnapshot; event_id_9_before=$before; event_id_9_before_trigger=$triggerBefore; event_id_9_after=$after; new_event_id_9=$newEvent9; push_native_event9_overlap=$overlap; production_trace_bus_event9=@($productionTrace | Where-Object { $_.stage -eq 'bus' -and $_.event_id -eq 9 }); probe_summary=$probeSummary;
        persisted_edr544_record_ids=$matchedAlertIds
        sysmon_generation=$generation
        evidence_files=@('artifacts/ready.json','artifacts/health.json','artifacts/events.jsonl','artifacts/callback.jsonl','artifacts/alerts.jsonl','artifacts/stats.json','artifacts/summary.json','probe.stdout.txt','probe.stderr.txt','trigger.stdout.txt','trigger.stderr.txt')
    }
    $summary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $runnerPath -Encoding UTF8
} catch {
    $runError = $_.Exception.Message
    if ($triggerProcess -and -not $triggerProcess.HasExited) {
        try { $triggerProcess.Kill() } catch { }
        [void]$triggerProcess.WaitForExit(5000)
    }
    if ($probeProcess -and -not $probeProcess.HasExited) {
        try { $probeProcess.Kill() } catch { }
        [void]$probeProcess.WaitForExit(5000)
    }
    if ($triggerProcess -and $triggerProcess.HasExited) { $triggerExitStatus = Read-ChildExitStatus -Process $triggerProcess; $triggerExitCode = $triggerExitStatus.code }
    if ($probeProcess -and $probeProcess.HasExited) { $probeExitStatus = Read-ChildExitStatus -Process $probeProcess; $probeExitCode = $probeExitStatus.code }
    $finishedUtc = [datetime]::UtcNow
    $after = Get-Sysmon9Snapshot -SinceUtc $startedUtc -UntilUtc $finishedUtc
    $channelAfter = Get-ChannelSnapshot
    $logClearBefore = Get-LogClearSnapshot -SinceUtc $startedUtc.AddHours(-1) -UntilUtc $startedUtc
    $logClearAfter = Get-LogClearSnapshot -SinceUtc $startedUtc -UntilUtc $finishedUtc
    $summary = [pscustomobject]@{ result='failed'; started_utc=$startedUtc.ToString('o'); ready=$ready; readiness_error=$readinessError; probe_pid=$(if($probeProcess){$probeProcess.Id}else{$null}); probe_exit_code=$probeExitCode; probe_exit_code_available=$probeExitStatus.available; probe_exit_code_error=$probeExitStatus.error; probe_timed_out=$probeTimedOut; trigger_path=$trigger; trigger_pid=$(if($triggerProcess){$triggerProcess.Id}else{$null}); trigger_exit_code=$triggerExitCode; trigger_exit_code_available=$triggerExitStatus.available; trigger_exit_code_error=$triggerExitStatus.error; trigger_timed_out=$triggerTimedOut; trigger_stdout_path=$(if($trigger){$triggerStdoutPath}else{$null}); trigger_stderr_path=$(if($trigger){$triggerStderrPath}else{$null}); run_error=$runError; sysmon_channel_before=$channelBefore; sysmon_channel_after=$channelAfter; log_clear_events_before=$logClearBefore; log_clear_events_during=$logClearAfter; processes_at_ready=$processesReady; processes_after=Get-ProcessSnapshot; event_id_9_before=$before; event_id_9_after=$after }
    $summary | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $runnerPath -Encoding UTF8
} finally {
    if ($triggerProcess -and -not $triggerProcess.HasExited) { try { $triggerProcess.Kill() } catch { }; [void]$triggerProcess.WaitForExit(5000) }
    if ($probeProcess -and -not $probeProcess.HasExited) { try { $probeProcess.Kill() } catch { }; [void]$probeProcess.WaitForExit(5000) }
    if ($triggerProcess -and $triggerProcess.HasExited) { $triggerExitStatus = Read-ChildExitStatus -Process $triggerProcess; $triggerExitCode = $triggerExitStatus.code }
    if ($probeProcess -and $probeProcess.HasExited) { $probeExitStatus = Read-ChildExitStatus -Process $probeProcess; $probeExitCode = $probeExitStatus.code }
}
Write-Output ($summary | ConvertTo-Json -Depth 10 -Compress)
if ($result -ne 'completed') { exit 1 }
exit 0
