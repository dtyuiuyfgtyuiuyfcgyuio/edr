$script:ciGateResults = @()

function Reset-CiGateResults {
    $script:ciGateResults = @()
}

function Invoke-Checked([string]$Command, [string[]]$Arguments) {
    $previousPreference = $ErrorActionPreference
    $previousGlobalPreference = $global:ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $global:ErrorActionPreference = 'Continue'
    try {
        $commandOutput = @(& $Command @Arguments 2>&1)
        $nativeExitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousPreference
        $global:ErrorActionPreference = $previousGlobalPreference
    }

    $script:ciNativeExitCode = $nativeExitCode
    $script:ciLastCommandOutput = @($commandOutput)
    if ($script:ciGateActive) {
        $script:ciGateCapturedOutput += $commandOutput
        if ($nativeExitCode -ne 0) {
            $failure = [InvalidOperationException]::new("$Command failed with exit $nativeExitCode")
            $failure.Data['NativeExitCode'] = [int]$nativeExitCode
            throw $failure
        }
        return
    }

    $commandOutput | ForEach-Object { Write-Output $_ }
    if ($nativeExitCode -ne 0) {
        $failure = [InvalidOperationException]::new("$Command failed with exit $nativeExitCode")
        $failure.Data['NativeExitCode'] = [int]$nativeExitCode
        throw $failure
    }
}

function Invoke-Gate([string]$Name, [string[]]$Command, [scriptblock]$Action, [string]$JUnit = '', [string[]]$RequiredCTest = @(), [string[]]$PermittedSkips = @()) {
    $logPath = Join-Path $report ($Name + '.log')
    $output = @()
    $exitCode = 0
    $skipped = 0
    $previousPreference = $ErrorActionPreference
    $previousGlobalPreference = $global:ErrorActionPreference
    try {
        # Windows PowerShell 5.1 converts native stderr to ErrorRecord objects.
        # With Stop, the first stderr line interrupts assignment and hides the
        # command's real exit code. Keep capture non-terminating for this gate.
        $ErrorActionPreference = 'Continue'
        $global:ErrorActionPreference = 'Continue'
        $script:gateSkipped = 0
        $script:ciNativeExitCode = $null
        $script:ciGateActive = $true
        $script:ciGateCapturedOutput = @()
        $global:LASTEXITCODE = 0
        $actionOutput = @(& $Action 2>&1)
        $skipped = $script:gateSkipped
        if ($null -ne $script:ciNativeExitCode -and $script:ciNativeExitCode -ne 0) {
            $exitCode = [int]$script:ciNativeExitCode
            throw "Gate command failed with exit $exitCode"
        }
        if (($null -eq $script:ciNativeExitCode -or $script:ciNativeExitCode -eq 0) -and $LASTEXITCODE -ne 0) {
            $exitCode = [int]$LASTEXITCODE
            throw "Gate command failed with exit $exitCode"
        }
        $output = @($script:ciGateCapturedOutput) + @($actionOutput)
    } catch {
        $output = @($script:ciGateCapturedOutput) + @($output)
        if ($exitCode -eq 0) {
            $nativeExit = $_.Exception.Data['NativeExitCode']
            if ($null -eq $nativeExit) { $nativeExit = $script:ciNativeExitCode }
            if (($null -eq $nativeExit -or [int]$nativeExit -eq 0) -and $LASTEXITCODE -ne 0) {
                $nativeExit = $LASTEXITCODE
            }
            if ($null -ne $nativeExit -and [int]$nativeExit -ne 0) {
                $exitCode = [int]$nativeExit
            } else {
                $exitCode = 1
            }
        }
        $output += $_.ToString()
    } finally {
        if ($JUnit -and ($exitCode -eq 0 -or (Test-Path -LiteralPath $JUnit -PathType Leaf))) {
            try {
                [xml]$xml = Get-Content -LiteralPath $JUnit -Raw -ErrorAction Stop
                $skipped = $xml.SelectNodes('//testcase/skipped').Count
                $cases = @($xml.SelectNodes('//testcase'))
                if ($RequiredCTest.Count -gt 0) {
                    Assert-CiTestCases $cases $RequiredCTest $PermittedSkips
                }
            } catch {
                if ($exitCode -eq 0) { $exitCode = 1 }
                $output += $_.ToString()
            }
        }
        $script:ciGateActive = $false
        $script:ciGateCapturedOutput = @()
        $ErrorActionPreference = $previousPreference
        $global:ErrorActionPreference = $previousGlobalPreference
        $output | ForEach-Object { Write-Output $_ }
        $logText = (($output | ForEach-Object { $_.ToString() }) -join "`r`n") + "`r`n"
        [IO.File]::WriteAllText($logPath, $logText, [Text.UTF8Encoding]::new($false))
        $relativeLog = $logPath.Substring($repo.Length + 1).Replace('\','/')
        $evidenceHash = (Get-FileHash -LiteralPath $logPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $evidenceBytes = (Get-Item -LiteralPath $logPath).Length
        $script:ciGateResults += [ordered]@{name=$Name;exit_code=$exitCode;skipped=$skipped;command=@($Command);evidence_path=$logPath;evidence=[ordered]@{path=$relativeLog;bytes=$evidenceBytes;sha256=$evidenceHash}}
        [IO.File]::WriteAllText((Join-Path $report 'test-results.json'),
            (ConvertTo-Json -InputObject @($script:ciGateResults) -Depth 8), [Text.UTF8Encoding]::new($false))
    }
    if ($exitCode -ne 0) { throw "$Name gate failed with exit $exitCode; see $logPath" }
}

function Assert-SelftestEvidence([string]$AlertsPath, [string]$ChainProbe) {
    if (-not (Test-Path -LiteralPath $AlertsPath -PathType Leaf)) {
        throw "Selftest alert ledger does not exist: $AlertsPath"
    }
    if ((Get-Item -LiteralPath $AlertsPath).Length -eq 0) {
        throw 'Selftest alert ledger is empty.'
    }

    $records = @(Get-Content -LiteralPath $AlertsPath | ForEach-Object {
        if (-not [string]::IsNullOrWhiteSpace($_)) { ConvertFrom-Json -InputObject $_ }
    })
    if ($records.Count -eq 0) { throw 'Selftest alert ledger contains no records.' }
    for ($index = 0; $index -lt $records.Count; $index++) {
        $record = $records[$index]
        foreach ($field in @('chain_seq','chain_prev','chain_hash')) {
            if ($null -eq $record.PSObject.Properties[$field]) {
                throw "Selftest alert ledger contains an unchained record at line $($index + 1)."
            }
        }
        if ([double]$record.chain_seq -ne ($index + 1) -or
            [string]$record.chain_prev -notmatch '^[0-9a-fA-F]{64}$' -or
            [string]$record.chain_hash -notmatch '^[0-9a-fA-F]{64}$') {
            throw "Selftest alert ledger has invalid chain fields at line $($index + 1)."
        }
    }
    $ruleIds = @($records | ForEach-Object { [string]$_.rule } | Sort-Object -Unique)
    foreach ($requiredRule in @('EDR-001','EDR-004')) {
        if ($ruleIds -notcontains $requiredRule) {
            throw "Selftest alert ledger is missing required rule hit $requiredRule."
        }
    }

    Invoke-Checked $ChainProbe @('open',$AlertsPath)
    $probeOutput = @($script:ciLastCommandOutput | ForEach-Object { $_.ToString() } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($probeOutput.Count -eq 0 -or $probeOutput[-1] -notmatch '^\d+$' -or
        [uint64]$probeOutput[-1] -ne [uint64]$records.Count) {
        throw 'Native alert-chain verification did not confirm every selftest record as chained.'
    }
}

function Assert-CiTestCases([object[]]$Cases, [string[]]$Required, [string[]]$PermittedSkips = @()) {
    if ($Cases.Count -ne $Required.Count -or @($Required | Sort-Object -Unique).Count -ne $Required.Count) {
        throw 'CTest case count differs from declarations or duplicate declarations were found.'
    }
    foreach ($name in $Required) {
        $found = @($Cases | Where-Object { $_.GetAttribute('name') -ceq $name })
        if ($found.Count -ne 1 -or $found[0].SelectSingleNode('failure|error') -or
            $found[0].GetAttribute('status') -eq 'disabled' -or
            ($found[0].SelectSingleNode('skipped') -and $name -cnotin $PermittedSkips)) {
            throw "Required CTest case did not pass: $name"
        }
    }
}
