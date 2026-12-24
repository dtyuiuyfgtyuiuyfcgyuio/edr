$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ci_gate_helpers.ps1')

$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('edr-ci-gate-test-' + [guid]::NewGuid().ToString('N'))
$tempRoot = [IO.Path]::GetFullPath($tempRoot)
$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
if (-not $tempRoot.StartsWith($tempBase, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'CI gate test temporary path escaped the system temp directory.'
}
New-Item -ItemType Directory -Path $tempRoot | Out-Null
try {
    $script:report = $tempRoot
    $script:repo = $tempRoot
    Reset-CiGateResults

    $failed = $false
    $secondCommandRan = $false
    try {
        Invoke-Gate 'stderr-and-exit' @('cmd.exe','/d','/c','echo stdout-line & echo stderr-line 1>&2 & exit /b 2') {
            Invoke-Checked 'cmd.exe' @('/d','/c','echo stdout-line & echo stderr-line 1>&2 & exit /b 2')
            $secondCommandRan = $true
            Invoke-Checked 'cmd.exe' @('/d','/c','echo second-command & exit /b 0')
        }
    } catch {
        $failed = $true
    }

    if (-not $failed) { throw 'Expected the nonzero native command to fail its gate.' }
    if ($secondCommandRan) { throw 'Gate action continued after its first failed native command.' }
    $result = Get-Content -LiteralPath (Join-Path $tempRoot 'test-results.json') -Raw | ConvertFrom-Json
    if ($result.Count -ne 1 -or $result[0].exit_code -ne 2) {
        throw ('Expected the exact native exit code 2 in test-results.json; got: ' + ($result | ConvertTo-Json -Compress))
    }
    $log = Get-Content -LiteralPath (Join-Path $tempRoot 'stderr-and-exit.log') -Raw
    if ($log -notmatch 'stdout-line' -or $log -notmatch 'stderr-line') {
        throw ('Expected stdout and stderr in the gate log; got: ' + $log)
    }

    Reset-CiGateResults
    $directFailed = $false
    try {
        Invoke-Gate 'direct-native-exit' @('cmd.exe','/d','/c','echo direct-stderr 1>&2 & exit /b 4') {
            & cmd.exe /d /c 'echo direct-stderr 1>&2 & exit /b 4'
        }
    } catch {
        $directFailed = $true
    }
    $directResult = Get-Content -LiteralPath (Join-Path $tempRoot 'test-results.json') -Raw | ConvertFrom-Json
    if (-not $directFailed -or $directResult.exit_code -ne 4) {
        throw ('Direct native commands must retain their exit code: ' + ($directResult | ConvertTo-Json -Compress))
    }

    Reset-CiGateResults
    Invoke-Gate 'successful-stderr' @('cmd.exe','/d','/c','echo success-out & echo success-err 1>&2 & exit /b 0') {
        Invoke-Checked 'cmd.exe' @('/d','/c','echo success-out & echo success-err 1>&2 & exit /b 0')
    }
    $result = Get-Content -LiteralPath (Join-Path $tempRoot 'test-results.json') -Raw | ConvertFrom-Json
    if ($result.exit_code -ne 0) {
        throw ('A native stderr line from an otherwise successful command failed the gate: ' + ($result | ConvertTo-Json -Compress))
    }
    $successfulLog = Get-Content -LiteralPath (Join-Path $tempRoot 'successful-stderr.log') -Raw
    if ($successfulLog -notmatch 'success-out' -or $successfulLog -notmatch 'success-err') {
        throw ('Expected successful stdout and stderr in gate log; got: ' + $successfulLog)
    }

    $catalog = @('unit', 'privileged')
    $cases = @(([xml]'<testsuite><testcase name="unit"/><testcase name="privileged"><skipped/></testcase></testsuite>').SelectNodes('//testcase'))
    Assert-CiTestCases $cases $catalog @('privileged')
    foreach ($bad in @('missing','duplicate','strict','failed','disabled')) {
        $sample = $cases
        $allowed = @('privileged')
        switch ($bad) {
            'missing' { $sample = @($cases[0]) }
            'duplicate' { $sample = @($cases[0],$cases[0]) }
            'strict' { $allowed = @() }
            'failed' { $sample = @($cases[0],([xml]'<testcase name="privileged"><failure/></testcase>').DocumentElement) }
            'disabled' { $sample = @($cases[0],([xml]'<testcase name="privileged" status="disabled"/>').DocumentElement) }
        }
        $rejected = $false
        try { Assert-CiTestCases $sample $catalog $allowed } catch { $rejected = $true }
        if (-not $rejected) { throw "Invalid CTest evidence accepted: $bad" }
    }

    $responseTest = Join-Path $PSScriptRoot '../console/response_channel.integration.test.js'
    $savedEdrBin = $env:EDR_BIN
    $savedCtestMode = $env:EDR_RESPONSE_CTEST
    $savedRequiredMode = $env:EDR_REQUIRE_NATIVE_RESPONSE
    try {
        $env:EDR_BIN = ''
        $env:EDR_RESPONSE_CTEST = '1'
        $env:EDR_REQUIRE_NATIVE_RESPONSE = ''
        $null = & node $responseTest
        if ($LASTEXITCODE -ne 77) { throw 'A skipped response test must return the CTest skip code 77.' }
        $env:EDR_REQUIRE_NATIVE_RESPONSE = '1'
        $null = & node $responseTest
        if ($LASTEXITCODE -ne 1) { throw 'The required response test must fail if it would otherwise skip.' }
    } finally {
        $env:EDR_BIN = $savedEdrBin
        $env:EDR_RESPONSE_CTEST = $savedCtestMode
        $env:EDR_REQUIRE_NATIVE_RESPONSE = $savedRequiredMode
    }

    $junit = Join-Path $tempRoot 'native-response.xml'
    $required = @('edr_response_channel_integration_tests','edr_quarantine_restore_native_tests')
    Set-Content -LiteralPath $junit -Encoding UTF8 -Value '<testsuite><testcase name="edr_response_channel_integration_tests"/><testcase name="edr_quarantine_restore_native_tests"><skipped/></testcase></testsuite>'
    Reset-CiGateResults
    Invoke-Gate 'optional-native' @('ctest') { } $junit
    if ($script:ciGateResults[0].skipped -ne 1) { throw 'An optional native skip must appear in gate evidence.' }
    $strictRejected = $false
    try { Invoke-Gate 'required-native' @('ctest') { } $junit $required }
    catch { $strictRejected = $true }
    if (-not $strictRejected -or $script:ciGateResults[1].exit_code -eq 0 -or $script:ciGateResults[1].skipped -ne 1) {
        throw 'The strict gate must reject and record the native quarantine skip.'
    }
    $failedNative = $false
    try {
        Invoke-Gate 'failed-native' @('ctest') {
            Invoke-Checked 'cmd.exe' @('/d','/c','exit /b 8')
        } $junit $required
    } catch { $failedNative = $true }
    if (-not $failedNative -or $script:ciGateResults[2].exit_code -ne 8 -or $script:ciGateResults[2].skipped -ne 1) {
        throw 'A failed CTest run must retain its exit code and any skip counts in JUnit.'
    }
    Set-Content -LiteralPath $junit -Encoding UTF8 -Value '<testsuite><testcase name="edr_response_channel_integration_tests"/></testsuite>'
    $missingNativeRejected = $false
    try { Invoke-Gate 'missing-native' @('ctest') { } $junit $required }
    catch { $missingNativeRejected = $true }
    if (-not $missingNativeRejected) { throw 'The strict gate must reject a missing native test.' }
    Set-Content -LiteralPath $junit -Encoding UTF8 -Value '<testsuite><testcase name="edr_response_channel_integration_tests"/><testcase name="edr_quarantine_restore_native_tests"/></testsuite>'
    Invoke-Gate 'complete-native' @('ctest') { } $junit $required

    $goodAlerts = Join-Path $tempRoot 'good-alerts.jsonl'
    [IO.File]::WriteAllLines($goodAlerts, @(
        '{"rule":"EDR-001","chain_seq":1,"chain_prev":"0000000000000000000000000000000000000000000000000000000000000000","chain_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}',
        '{"rule":"EDR-004","chain_seq":2,"chain_prev":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","chain_hash":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}'
    ), [Text.UTF8Encoding]::new($false))
    $fakeChainProbe = Join-Path $tempRoot 'fake-chain-probe.cmd'
    [IO.File]::WriteAllLines($fakeChainProbe, @('@echo off','echo 2','exit /b 0'), [Text.Encoding]::ASCII)
    Assert-SelftestEvidence -AlertsPath $goodAlerts -ChainProbe $fakeChainProbe

    $emptyAlerts = Join-Path $tempRoot 'empty-alerts.jsonl'
    [IO.File]::WriteAllText($emptyAlerts, '', [Text.UTF8Encoding]::new($false))
    $emptyRejected = $false
    try { Assert-SelftestEvidence -AlertsPath $emptyAlerts -ChainProbe $fakeChainProbe }
    catch { $emptyRejected = $true }
    if (-not $emptyRejected) { throw 'An empty selftest alert ledger was accepted.' }

    $missingRuleAlerts = Join-Path $tempRoot 'missing-rule-alerts.jsonl'
    [IO.File]::WriteAllText($missingRuleAlerts,
        '{"rule":"EDR-001","chain_seq":1,"chain_prev":"0000000000000000000000000000000000000000000000000000000000000000","chain_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}' + "`r`n",
        [Text.UTF8Encoding]::new($false))
    $missingRuleRejected = $false
    try { Assert-SelftestEvidence -AlertsPath $missingRuleAlerts -ChainProbe $fakeChainProbe }
    catch { $missingRuleRejected = $true }
    if (-not $missingRuleRejected) { throw 'A selftest ledger missing EDR-004 was accepted.' }

    $legacyAlerts = Join-Path $tempRoot 'legacy-alerts.jsonl'
    [IO.File]::WriteAllLines($legacyAlerts, @('{"rule":"EDR-001"}','{"rule":"EDR-004"}'),
        [Text.UTF8Encoding]::new($false))
    $legacyRejected = $false
    try { Assert-SelftestEvidence -AlertsPath $legacyAlerts -ChainProbe $fakeChainProbe }
    catch { $legacyRejected = $true }
    if (-not $legacyRejected) { throw 'An all-legacy alert ledger was accepted as chain verified.' }

    $malformedAlerts = Join-Path $tempRoot 'malformed-alerts.jsonl'
    [IO.File]::WriteAllText($malformedAlerts, '{bad json}' + "`r`n", [Text.UTF8Encoding]::new($false))
    $malformedRejected = $false
    try { Assert-SelftestEvidence -AlertsPath $malformedAlerts -ChainProbe $fakeChainProbe }
    catch { $malformedRejected = $true }
    if (-not $malformedRejected) { throw 'A malformed selftest alert ledger was accepted.' }

    $failingChainProbe = Join-Path $tempRoot 'failing-chain-probe.cmd'
    [IO.File]::WriteAllLines($failingChainProbe, @('@echo off','exit /b 9'), [Text.Encoding]::ASCII)
    $chainFailureRejected = $false
    try { Assert-SelftestEvidence -AlertsPath $goodAlerts -ChainProbe $failingChainProbe }
    catch { $chainFailureRejected = $true }
    if (-not $chainFailureRejected) { throw 'A selftest alert ledger with failed chain verification was accepted.' }

    $mismatchChainProbe = Join-Path $tempRoot 'mismatch-chain-probe.cmd'
    [IO.File]::WriteAllLines($mismatchChainProbe, @('@echo off','echo 1','exit /b 0'), [Text.Encoding]::ASCII)
    $chainCountRejected = $false
    try { Assert-SelftestEvidence -AlertsPath $goodAlerts -ChainProbe $mismatchChainProbe }
    catch { $chainCountRejected = $true }
    if (-not $chainCountRejected) { throw 'A chain verifier that omitted a ledger record was accepted.' }

    Write-Output 'ci_gate_tests: PASS (stderr, exit code, and selftest evidence assertions)'
} finally {
    $resolvedTempRoot = [IO.Path]::GetFullPath($tempRoot)
    if ($resolvedTempRoot.StartsWith($tempBase, [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolvedTempRoot -Recurse -Force
    }
}
