# Offline integration tests. WinEvt reads are replaced at the OS boundary;
# the real runner launches a controlled local process and writes real evidence.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$runner = Join-Path $repo 'scripts\verify_sysmon_delivery.ps1'
# Execute the runner's real pure correlation function without starting its main
# process path. This tests behavior, not a duplicated acceptance implementation.
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($runner, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'Runner PowerShell parse failed' }
$overlapFunction = $ast.FindAll({ param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Get-SysmonRecordOverlap'
}, $true)
if (@($overlapFunction).Count -ne 1) { throw 'Correlation function not found' }
Invoke-Expression $overlapFunction[0].Extent.Text
$native = @([pscustomobject]@{event_id=9;record_id=42;process_id=70})
$callback = @([pscustomobject]@{action='deliver';event_id=9;record_id_exact='42'})
$trace = @([pscustomobject]@{
    component='edr-sysmon';stage='bus';event_id=9;record_id_exact='42';success=$true;result='pushed'
})
$matched = Get-SysmonRecordOverlap -NativeRecords $native -CallbackRecords $callback -ProductionTrace $trace -TriggerPid 70
if (-not $matched.matched -or @($matched.common_record_ids).Count -ne 1 -or $matched.common_record_ids[0] -ne 42) {
    throw 'Same native/callback/production record must match'
}
$different = @([pscustomobject]@{action='deliver';event_id=9;record_id_exact='43'})
if ((Get-SysmonRecordOverlap -NativeRecords $native -CallbackRecords $different -ProductionTrace $trace -TriggerPid 70).matched) {
    throw 'Different record IDs must not imply delivery'
}
if ((Get-SysmonRecordOverlap -NativeRecords $native -CallbackRecords $callback -ProductionTrace $trace -TriggerPid 71).matched) {
    throw 'An unrelated process must not satisfy trigger delivery'
}
$trace[0].stage = 'queue'
if ((Get-SysmonRecordOverlap -NativeRecords $native -CallbackRecords $callback -ProductionTrace $trace).matched) {
    throw 'Enqueue alone must not imply bus delivery'
}
$trace[0].stage = 'bus'
$trace[0].success = $false
if ((Get-SysmonRecordOverlap -NativeRecords $native -CallbackRecords $callback -ProductionTrace $trace).matched) {
    throw 'Failed bus record must not imply delivery'
}
if ((Get-SysmonRecordOverlap -NativeRecords @() -CallbackRecords $callback -ProductionTrace $trace).matched) {
    throw 'Missing native evidence must not imply delivery'
}
Write-Output 'Sysmon runner six record-correlation contracts passed'

$fixture = Join-Path $repo ('.omo\evidence\edr-sysmon-observe-20261027\runner-tests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
$source = Join-Path $fixture 'HangProbe.cs'
$exe = Join-Path $fixture 'HangProbe.exe'
@'
using System.Threading;
class HangProbe { static void Main(string[] args) { Thread.Sleep(60000); } }
'@ | Set-Content -LiteralPath $source -Encoding ASCII
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $compiler /nologo /target:exe "/out:$exe" $source
if ($LASTEXITCODE -ne 0) { throw 'Failed to compile controlled probe fixture' }

# These stubs prevent the test from reading the host Sysmon source.
function Get-WinEvent {
    [CmdletBinding()]
    param([string]$ListLog, [hashtable]$FilterHashtable, [int]$MaxEvents)
    if ($ListLog) {
        return [pscustomobject]@{
            LogName=$ListLog; IsEnabled=$true; RecordCount=0;
            OldestRecordNumber=0; LogFilePath=$source;
            LastWriteTime=[datetime]::UtcNow; LogMode='Circular'; MaximumSizeInBytes=1048576
        }
    }
    if ($FilterHashtable.LogName -ne 'Microsoft-Windows-Sysmon/Operational') {
        if ($global:SysmonFixtureCleared -and $FilterHashtable.LogName -eq 'System') {
            $event = [pscustomobject]@{TimeCreated=[datetime]::UtcNow;RecordId=42;Id=104}
            $event | Add-Member ScriptMethod ToXml {
                return '<Event><System><Channel>System</Channel></System><UserData><LogFileCleared><Channel>' + $global:SysmonFixtureClearedChannel + '</Channel></LogFileCleared></UserData></Event>'
            }
            return $event
        }
        return @()
    }
    if ($global:SysmonFixtureArtifactDirectory) {
        $timestampFile = Join-Path $global:SysmonFixtureArtifactDirectory 'native-utc.txt'
        if (Test-Path -LiteralPath $timestampFile) {
            $time = [datetime]::Parse((Get-Content -LiteralPath $timestampFile -Raw)).ToUniversalTime()
            if ($time -ge $FilterHashtable.StartTime.ToUniversalTime() -and
                $time -le $FilterHashtable.EndTime.ToUniversalTime()) {
                $event = [pscustomobject]@{TimeCreated=$time;RecordId=42;Id=9}
                $event | Add-Member ScriptMethod ToXml {
                    return '<Event><EventData><Data Name="ProcessId">70</Data></EventData></Event>'
                }
                return $event
            }
        }
    }
    return @()
}

$readySource = Join-Path $fixture 'ReadyProbe.cs'
$readyExe = Join-Path $fixture 'ReadyProbe.exe'
@'
using System;
using System.IO;
using System.Threading;
class ReadyProbe {
    static void Main(string[] args) {
        string dir = args[1]; Directory.CreateDirectory(dir);
        string start = DateTime.UtcNow.ToString("o");
        Console.WriteLine("READY {\"utc\":\"" + start + "\",\"push_ready\":true,\"pull_ready\":true}");
        Console.Out.Flush(); Thread.Sleep(100);
        File.WriteAllText(Path.Combine(dir,"native-utc.txt"), DateTime.UtcNow.ToString("o"));
        string callback = "{\"action\":\"deliver\",\"event_id\":9,\"record_id_exact\":\"42\"}\n";
        if (Environment.GetEnvironmentVariable("SYSMON_TEST_BAD_EVIDENCE") == "1") callback += "broken JSON\n";
        File.WriteAllText(Path.Combine(dir,"callback.jsonl"), callback);
        string alertId = Environment.GetEnvironmentVariable("SYSMON_TEST_ALERT_ID");
        File.WriteAllText(Path.Combine(dir,"alerts.jsonl"), "{\"rule\":\"EDR-544\",\"fields\":{\"sysmon_event_id\":\"9\",\"sysmon_channel\":\"Microsoft-Windows-Sysmon/Operational\",\"sysmon_record_id\":\"" + alertId + "\"}}\n");
        Console.Error.WriteLine("{\"component\":\"edr-sysmon\",\"stage\":\"bus\",\"event_id\":9,\"record_id_exact\":\"42\",\"success\":true,\"result\":\"pushed\"}");
        Console.Error.Flush(); Thread.Sleep(400);
        File.WriteAllText(Path.Combine(dir,"summary.json"), "{\"collection_ok\":true,\"rule_ok\":true,\"finished_utc\":\"" + DateTime.UtcNow.ToString("o") + "\"}");
    }
}
'@ | Set-Content -LiteralPath $readySource -Encoding ASCII
& $compiler /nologo /target:exe "/out:$readyExe" $readySource
if ($LASTEXITCODE -ne 0) { throw 'Failed to compile ready probe fixture' }
foreach ($caseName in @('matching-evidence', 'malformed-evidence', 'mismatched-alert', 'same-id-different-generation', 'unrelated-channel-cleared')) {
    $badEvidence = $caseName -eq 'malformed-evidence'
    $global:SysmonFixtureCleared = $caseName -in @('same-id-different-generation', 'unrelated-channel-cleared')
    $global:SysmonFixtureClearedChannel = if ($caseName -eq 'unrelated-channel-cleared') { 'Application' } else { 'Microsoft-Windows-Sysmon/Operational' }
    $env:SYSMON_TEST_ALERT_ID = if ($caseName -eq 'mismatched-alert') { '43' } else { '42' }
    $caseOutput = Join-Path $fixture $caseName
    $global:SysmonFixtureArtifactDirectory = Join-Path $caseOutput 'artifacts'
    $env:SYSMON_TEST_BAD_EVIDENCE = if ($badEvidence) { '1' } else { '0' }
    & $runner -ProbeExe $readyExe -RulesPath (Join-Path $repo 'rules\rules.json') `
        -OutputDirectory $caseOutput -DurationSeconds 1 -ReadyTimeoutSeconds 5 | Out-Null
    $caseExit = $LASTEXITCODE
    $caseResult = Get-Content -LiteralPath (Join-Path $caseOutput 'runner.json') -Raw | ConvertFrom-Json
    if ($badEvidence) {
        if ($caseExit -eq 0 -or $caseResult.result -eq 'completed') {
            throw 'Malformed callback evidence must prevent completion without a trigger'
        }
        if ($caseResult.run_error -notmatch 'callback_jsonl_invalid') { throw 'Evidence parse error missing' }
    } elseif ($caseName -eq 'same-id-different-generation') {
        if ($caseExit -eq 0 -or $caseResult.result -ne 'inconclusive' -or $caseResult.sysmon_generation.ok) {
            throw 'Matching record ID from a cleared channel must remain inconclusive'
        }
    } elseif ($caseName -eq 'mismatched-alert') {
        if ($caseExit -eq 0 -or $caseResult.result -eq 'completed') {
            throw 'A different EventRecordID in the persisted alert must prevent completion'
        }
    } elseif ($caseExit -ne 0 -or $caseResult.result -ne 'completed') {
        throw ('Aligned native/callback/production evidence must complete: ' + ($caseResult | ConvertTo-Json -Depth 3 -Compress))
    }
}
Remove-Item Env:SYSMON_TEST_BAD_EVIDENCE
Remove-Item Env:SYSMON_TEST_ALERT_ID
$global:SysmonFixtureArtifactDirectory = $null
$global:SysmonFixtureCleared = $false
Write-Output 'Sysmon runner positive and malformed-evidence contracts passed'

$output = Join-Path $fixture 'readiness-timeout'
& $runner -ProbeExe $exe -RulesPath (Join-Path $repo 'rules\rules.json') `
    -OutputDirectory $output -DurationSeconds 1 -ReadyTimeoutSeconds 5 | Out-Null
$exitCode = $LASTEXITCODE
$result = Get-Content -LiteralPath (Join-Path $output 'runner.json') -Raw | ConvertFrom-Json
if ($exitCode -eq 0) { throw 'A probe that never becomes ready must fail' }
if ($result.ready) { throw 'A silent process was incorrectly marked ready' }
if (-not $result.probe_timed_out) { throw 'Readiness timeout must be explicitly recorded' }
if ($result.run_error -notmatch 'ready|readiness') { throw 'Readiness timeout reason missing' }
if ($null -eq $result.probe_exit_code) { throw 'Terminated child exit code missing' }
if (Get-Process -Id $result.probe_pid -ErrorAction SilentlyContinue) {
    throw 'Runner returned with its controlled child still alive'
}
Write-Output 'Sysmon runner readiness-timeout contract passed'
