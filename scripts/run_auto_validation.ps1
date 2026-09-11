[CmdletBinding()]
param(
    [string]$Root = 'C:\edr-test-auto'
)

$ErrorActionPreference = 'Stop'
$runId = Get-Date -Format 'yyyyMMdd-HHmmss'
$resultDir = Join-Path $Root "results\$runId"
$agent = $null
$failure = $null

New-Item -ItemType Directory -Path $resultDir -Force | Out-Null

$result = [ordered]@{
    run_id = $runId
    started_at = (Get-Date).ToUniversalTime().ToString('o')
    computer_name = $env:COMPUTERNAME
    user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    os = (Get-CimInstance Win32_OperatingSystem).Caption
    agent_started = $false
    imonitor_started = $false
    imonitor_startup_stdout = $null
    probe_event_count = 0
    new_rule_alert_ids = @()
    imonitor_alert_ids = @()
    file_read_probe_ok = $false
    file_read_probe_error = $null
    file_read_alert_count = 0
    parse_failed_count = 0
    edr_062_hit = $false
    esentutl_exit_code = $null
    hook_probe_ran = $false
    hook_event_types = @()
    hook_probe_error = $null
    hook_events_unsupported_note = 'emMSGHook* (ReadProcessMemory/QueueApcThread/WriteProcessMemory/SetContextThread) belongs to the commercial "event monitoring extension"; the test license driver silently ignores those message configs, so absence of PROCESS_READ/APC_INJECT/MEMORY_WRITE/CONTEXT_CHANGE alerts is expected and not a failure.'
    failure = $null
    success = $false
    result_directory = $resultDir
    completed_at = $null
}

try {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this validation from an elevated Administrator console.'
    }

    $edrPath = Join-Path $Root 'edr.exe'
    $sourceConfig = Join-Path $Root 'config\edr.config.json'
    $rulesPath = Join-Path $Root 'rules\rules.json'
    foreach ($path in @($edrPath, $sourceConfig, $rulesPath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Required file is missing: $path"
        }
    }

    $testConfig = Join-Path $resultDir 'vm-test.config.json'
    $alertsPath = Join-Path $resultDir 'alerts.jsonl'
    $config = Get-Content -LiteralPath $sourceConfig -Raw | ConvertFrom-Json
    $config.enable_imonitor = $true
    $config.enable_imonitor_process_open = $true
    $config.enable_imonitor_remote_thread = $true
    $config.enable_imonitor_credential_monitor = $true
    $config.enable_imonitor_injection_deep = $true
    $config.alerts_path = $alertsPath
    $config.eventlog = $false
    $config.reporter.enable = $false
    $config.response_channel.enable = $false
    $config.auto_response.enable = $false
    $configJson = $config | ConvertTo-Json -Depth 12
    [System.IO.File]::WriteAllText($testConfig, $configJson, [System.Text.UTF8Encoding]::new($false))

    $agentStdout = Join-Path $resultDir 'agent.stdout.log'
    $agentStderr = Join-Path $resultDir 'agent.stderr.log'
    $agentArgs = @('--console', '--config', "`"$testConfig`"", '--rules', "`"$rulesPath`"")
    $agent = Start-Process -FilePath $edrPath `
        -ArgumentList $agentArgs -WorkingDirectory $resultDir -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $agentStdout -RedirectStandardError $agentStderr

    $startupDeadline = (Get-Date).AddSeconds(30)
    $imonitorStarted = $false
    $agentUnexpectedExit = $false
    do {
        Start-Sleep -Milliseconds 500
        $agent.Refresh()
        if ($agent.HasExited) {
            $agentUnexpectedExit = $true
            throw "EDR exited during startup with code $($agent.ExitCode)."
        }
        $startupLog = ''
        try {
            if (Test-Path -LiteralPath $agentStderr) {
                $startupLog = Get-Content -LiteralPath $agentStderr -Raw
            }
        } catch {}
        $startupFailed = $startupLog -match '\[edr-imonitor\] (Start|message configuration|session configuration) failed'
        $imonitorStartedLine = $startupLog -match '\[edr\] iMonitor collector started'
        if (-not $startupFailed -and ($imonitorStartedLine -or $startupLog -match '\[edr-imonitor\]')) {
            $imonitorStarted = $true
            $result.imonitor_startup_stdout = ($startupLog -split "`r?`n" |
                Select-String -Pattern '\[edr-imonitor\]|iMonitor collector started' | ForEach-Object { $_.Line }) -join '; '
        }
        $ready = $startupLog -match '\[edr\] running \(Ctrl\+C to stop\)'
        if ($imonitorStarted -and $ready) { break }
    } while ((Get-Date) -lt $startupDeadline)

    $agentStarted = $true
    $result.agent_started = $true

    if (-not $imonitorStarted) {
        $tail = if (Test-Path -LiteralPath $agentStderr) {
            (Get-Content -LiteralPath $agentStderr -Tail 20) -join ' | '
        } else { '' }
        throw "iMonitor collector did not start. stderr tail: $tail"
    }
    $result.imonitor_started = $true

    Start-Sleep -Seconds 10

    $probeText = "Start-Sleep -Seconds 6; `$p = Get-Process -Name System; Write-Output 'EDR_VM_AUTO_PROBE_DONE'"
    $encodedProbe = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probeText))
    $probeStdout = Join-Path $resultDir 'probe.stdout.log'
    $probe = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -ArgumentList @('-NoProfile', '-NonInteractive', '-enc', $encodedProbe) `
        -WorkingDirectory $resultDir -Wait -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $probeStdout -RedirectStandardError (Join-Path $resultDir 'probe.stderr.log')

    Start-Sleep -Seconds 5

    # --- FILE_READ probe: read SAM hive as SYSTEM via esentutl VSS copy ---
    $esentutlPath = Join-Path $env:SystemRoot 'System32\esentutl.exe'
    $samSource = Join-Path $env:SystemRoot 'System32\config\SAM'
    foreach ($path in @($esentutlPath, $samSource)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Required file is missing: $path"
        }
    }
    $freadSuffix = [System.Guid]::NewGuid().ToString('N').Substring(0, 6)
    $freadId = "fread-$runId-$freadSuffix"
    $freadCmd = Join-Path $Root "$freadId.cmd"
    $freadLog = Join-Path $Root "$freadId.log"
    $samCopy = Join-Path $Root "$freadId.bin"
    $freadTask = $freadId
    $freadCmdBody = "@echo off`r`n" +
        "`"$esentutlPath`" /y /vss `"$samSource`" /d `"$samCopy`" > `"$freadLog`" 2>&1`r`n" +
        "echo EXITCODE=%ERRORLEVEL% >> `"$freadLog`""
    [System.IO.File]::WriteAllText($freadCmd, $freadCmdBody, [System.Text.Encoding]::ASCII)
    try {
        $taskStart = (Get-Date).AddMinutes(2).ToString('HH:mm')
        & schtasks.exe /Create /TN $freadTask /TR "`"$freadCmd`"" /SC ONCE /ST $taskStart /RU SYSTEM /F 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "schtasks create failed (code $LASTEXITCODE)" }
        & schtasks.exe /Run /TN $freadTask 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "schtasks run failed (code $LASTEXITCODE)" }
        $freadDeadline = (Get-Date).AddSeconds(45)
        $esentutlExit = $null
        do {
            Start-Sleep -Milliseconds 500
            if (Test-Path -LiteralPath $freadLog) {
                $exitMatch = Get-Content -LiteralPath $freadLog -ErrorAction SilentlyContinue |
                    Select-String -Pattern 'EXITCODE=(\d+)'
                if ($exitMatch) {
                    $esentutlExit = [int]$exitMatch.Matches[0].Groups[1].Value
                }
            }
        } while ($null -eq $esentutlExit -and (Get-Date) -lt $freadDeadline)
        if ($null -eq $esentutlExit) {
            & schtasks.exe /End /TN $freadTask 2>&1 | Out-Null
            $result.file_read_probe_error = 'esentutl did not finish within 45s (task ended)'
        }
        $result.esentutl_exit_code = $esentutlExit
        $result.file_read_probe_ok = (Test-Path -LiteralPath $samCopy) -and $esentutlExit -eq 0
    }
    catch {
        $result.file_read_probe_ok = $false
        $result.file_read_probe_error = $_.Exception.Message
    }
    finally {
        & schtasks.exe /Delete /TN $freadTask /F 2>&1 | Out-Null
        Remove-Item -LiteralPath $freadCmd, $freadLog -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $samCopy -Force -ErrorAction SilentlyContinue
    }

    Start-Sleep -Seconds 8

    # --- hook probe: expected absence under test license (recorded, not fatal) ---
    $hookProbePath = Join-Path $Root 'imonitor_probe.exe'
    if (Test-Path -LiteralPath $hookProbePath) {
        try {
            $hookProbe = Start-Process -FilePath $hookProbePath -ArgumentList @('all') `
                -WorkingDirectory $resultDir -PassThru -WindowStyle Hidden `
                -RedirectStandardOutput (Join-Path $resultDir 'hook.stdout.log') `
                -RedirectStandardError (Join-Path $resultDir 'hook.stderr.log')
            if (-not $hookProbe.WaitForExit(20000)) {
                Stop-Process -Id $hookProbe.Id -Force -ErrorAction SilentlyContinue
                $result.hook_probe_ran = $false
                $result.hook_probe_error = 'hook probe timed out after 20s and was terminated'
            } else {
                $result.hook_probe_ran = $true
            }
        } catch {
            $result.hook_probe_ran = $false
            $result.hook_probe_error = $_.Exception.Message
        }
    } else {
        $result.hook_probe_ran = $false
        $result.hook_probe_error = 'imonitor_probe.exe not found'
    }

    Start-Sleep -Seconds 5

    $newRuleAlerts = @()
    $imonitorAlerts = @()
    $fileReadAlertCount = 0
    $edr062Hit = $false
    $hookEventTypes = @()
    $parseFailedCount = 0
    if (Test-Path -LiteralPath $alertsPath) {
        foreach ($line in Get-Content -LiteralPath $alertsPath) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            try {
                $candidate = $line | ConvertFrom-Json
                if ($candidate.rule -match '^EDR-06[0-9]$') {
                    $newRuleAlerts += $candidate.rule
                    $imonitorAlerts += $candidate
                }
                # FILE_READ success requires the EDR-062 rule hit itself,
                # so the count and the hit flag share the same causal source.
                if ($candidate.rule -eq 'EDR-062' -and $candidate.type -eq 'FILE_READ' -and
                    $candidate.fields.source -eq 'imonitor') {
                    $fileReadAlertCount++
                    $edr062Hit = $true
                }
                if ($candidate.type -in @('PROCESS_READ', 'APC_INJECT', 'MEMORY_WRITE', 'CONTEXT_CHANGE')) {
                    $hookEventTypes += $candidate.type
                }
            } catch {
                $parseFailedCount++
            }
        }
    }
    $result.parse_failed_count = $parseFailedCount
    $result.file_read_alert_count = $fileReadAlertCount
    $result.edr_062_hit = $edr062Hit
    $result.hook_event_types = @($hookEventTypes | Sort-Object -Unique)
    $result.new_rule_alert_ids = @($newRuleAlerts | Sort-Object -Unique)
    $result.imonitor_alert_ids = @($imonitorAlerts | ForEach-Object {
        "$($_.rule):$($_.type)"
    } | Sort-Object -Unique)

    $rawCount = 0
    $rawTypes = @{}
    if (Test-Path -LiteralPath $alertsPath) {
        foreach ($line in Get-Content -LiteralPath $alertsPath) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            try {
                $e = $line | ConvertFrom-Json
                if ($e.fields.source -eq 'imonitor') {
                    $rawCount++
                    if ($rawTypes.ContainsKey($e.type)) { $rawTypes[$e.type]++ }
                    else { $rawTypes[$e.type] = 1 }
                }
            } catch {}
        }
    }
    if ($rawCount -eq 0) {
        $result.imonitor_startup_stdout = "$($result.imonitor_startup_stdout) [no imonitor source events observed]"
    }
    $result.probe_event_count = $rawCount
    $result.raw_event_types = $rawTypes
}
catch {
    $failure = $_.Exception.Message
}
finally {
    if ($agent) {
        if (-not $agent.HasExited) {
            Stop-Process -Id $agent.Id -Force -ErrorAction SilentlyContinue
            Wait-Process -Id $agent.Id -Timeout 10 -ErrorAction SilentlyContinue
        }
    }
    $result.failure = $failure
    $result.success = (-not $failure -and $result.agent_started -and $result.imonitor_started -and
        $result.probe_event_count -gt 0 -and $result.file_read_probe_ok -and
        $result.file_read_alert_count -gt 0 -and $result.edr_062_hit)
    $result.completed_at = (Get-Date).ToUniversalTime().ToString('o')

    $resultPath = Join-Path $resultDir 'result.json'
    $resultJson = $result | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($resultPath, $resultJson, [System.Text.UTF8Encoding]::new($false))
    Write-Host $resultJson
    Write-Host "Result: $resultPath"
}

if (-not $result.success) { exit 1 }
