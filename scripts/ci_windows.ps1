[CmdletBinding()]
param(
    [string]$BuildDir = 'build-ci',
    [ValidateSet('OFF','ON','AUTO')][string]$IMonitor = 'OFF',
    [ValidateSet('NONE','MINIFILTER','WFP','ALL')][string]$DriverVariant = 'ALL',
    [string]$WindowsSdk = '10.0.22621.0',
    [switch]$RequireNativeResponse
)
$ErrorActionPreference = 'Stop'
# Configure and compile in the same UTF-8 code page so localized MSVC
# /showIncludes prefixes survive CMake detection and Ninja dependency parsing.
& chcp.com 65001 > $null
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Text.UTF8Encoding]::new($false)
$ctestBanner = (& ctest --version | Select-Object -First 1)
if ($LASTEXITCODE -ne 0 -or $ctestBanner -notmatch '^ctest version (\d+\.\d+)' -or
    [version]$Matches[1] -lt [version]'3.21') { throw 'CTest 3.21 or later is required for JUnit output.' }
& py -3.12 -c 'import sys; print(sys.version)'
if ($LASTEXITCODE -ne 0) { throw 'Python 3.12 is required for Windows CI.' }
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
Set-Location -LiteralPath $repo
$build = [IO.Path]::GetFullPath((Join-Path $repo $BuildDir))
if (-not $build.StartsWith($repo.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'CI build directory must be a child of this checkout, not the checkout root.'
}
New-Item -ItemType Directory -Path $build -Force | Out-Null
$driverBuild = [IO.Path]::GetFullPath((Join-Path $repo ($BuildDir + '-driver')))
if (-not $driverBuild.StartsWith($repo.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'CI driver build directory must be a child of this checkout.'
}
if ($driverBuild -eq $build) { throw 'User-mode and driver build trees must be separate.' }
New-Item -ItemType Directory -Path $driverBuild -Force | Out-Null
$report = Join-Path $build ('acceptance-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $report | Out-Null
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = $null
if (Test-Path -LiteralPath $vswhere) {
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
}
if (-not $vs) {
    # Unregistered BuildTools installs (offline/CI images) leave no vswhere
    # instance record; probe the standard install paths before failing.
    foreach ($candidate in @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\2022\BuildTools'),
        (Join-Path $env:ProgramFiles 'Microsoft Visual Studio\2022\BuildTools'))) {
        if (Test-Path -LiteralPath (Join-Path $candidate 'VC\Auxiliary\Build\vcvars64.bat')) {
            $vs = $candidate
            break
        }
    }
}
if (-not $vs) { throw 'MSVC x64 toolchain is required.' }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
# Import the selected SDK environment without printing the inherited CI secrets.
$environmentLines = & cmd.exe /d /s /c ('"' + $vcvars + '" ' + $WindowsSdk + ' >nul && set')
if ($LASTEXITCODE -ne 0) { throw 'MSVC environment initialization failed.' }
foreach ($line in $environmentLines) {
    if ($line -match '^([^=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process') }
}
$actualWindowsSdk = ([string]$env:WindowsSDKVersion).TrimEnd([char]92, [char]47)
if ($actualWindowsSdk -ne $WindowsSdk) { throw "MSVC environment selected Windows SDK '$actualWindowsSdk', expected '$WindowsSdk'." }
$ninja = Get-Command ninja.exe -CommandType Application -ErrorAction SilentlyContinue
$ninjaPath = if ($ninja) { $ninja.Source } else { Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe' }
if (-not (Test-Path -LiteralPath $ninjaPath -PathType Leaf)) { throw 'Ninja is required.' }
$nodeVersion = (& node --version)
if ($LASTEXITCODE -ne 0) { throw 'Node.js is required.' }
$nodeMajor = [int](([string]$nodeVersion).Trim() -replace '^v', '').Split('.')[0]
if ($nodeMajor -lt 20) { throw 'Node.js >=20 is required.' }
. (Join-Path $PSScriptRoot 'ci_gate_helpers.ps1')
Reset-CiGateResults
Invoke-Checked node @('scripts/build_provenance.js','snapshot','--output',(Join-Path $report 'source-before.json'))
Invoke-Checked cmake @('-S','.','-B',$build,'-G','Ninja','-DCMAKE_BUILD_TYPE=Release',
    "-DCMAKE_MAKE_PROGRAM=$ninjaPath","-DCMAKE_SYSTEM_VERSION=$WindowsSdk","-DEDR_IMONITOR=$IMonitor",'-DEDR_DRIVER_FEATURES=NONE','-DBUILD_TESTING=ON')
Invoke-Checked cmake @('--build',$build,'--clean-first','--parallel','4')
# A successful link does not establish that Ninja tracks header changes.
$headerDependencies = & $ninjaPath -C $build -t deps 'CMakeFiles/edr.dir/user/main.cpp.obj'
if ($LASTEXITCODE -ne 0 -or -not ($headerDependencies -match '#deps [1-9][0-9]*')) {
    throw 'MSVC/Ninja header dependencies are missing; acceptance is invalid. Retry with a new -BuildDir so compiler detection runs in the UTF-8 code page.'
}
Invoke-Checked cmake @('--build',$build,'--target','edr_sysmon_live_probe','--parallel','4')
Invoke-Checked cmake @('-S','.','-B',$driverBuild,'-G','Ninja','-DCMAKE_BUILD_TYPE=Release',
    "-DCMAKE_MAKE_PROGRAM=$ninjaPath","-DCMAKE_SYSTEM_VERSION=$WindowsSdk","-DEDR_IMONITOR=OFF","-DEDR_DRIVER_FEATURES=$DriverVariant",'-DBUILD_TESTING=OFF')
Invoke-Checked cmake @('--build',$driverBuild,'--target','edrdrv','--clean-first','--parallel','4')
Invoke-Checked npm.cmd @('ci','--prefix','console','--ignore-scripts','--no-audit','--no-fund')
Invoke-Checked npm.cmd @('ci','--prefix','console/mcp','--ignore-scripts','--no-audit','--no-fund')
$env:EDR_BIN = Join-Path $build 'edr.exe'
$env:EDR_REPORTER_PROBE = Join-Path $build 'edr_reporter_ingest_probe.exe'
$env:EDR_ALERT_CHAIN_PROBE = Join-Path $build 'edr_alert_chain_probe.exe'
$env:EDR_INCIDENT_CHAIN_PROBE = Join-Path $build 'edr_incident_chain_probe.exe'
$env:EDR_REQUIRE_NATIVE_RESPONSE = if ($RequireNativeResponse) { '1' } else { '' }
$ctestXml = Join-Path $report 'ctest.xml'
# Require every declared test, even when Python or Node was missed at configure time.
$requiredCTest = @([regex]::Matches([IO.File]::ReadAllText((Join-Path $repo 'CMakeLists.txt')),
    '(?m)^\s*add_test\(\s*NAME\s+([A-Za-z0-9_]+)\b') | ForEach-Object { $_.Groups[1].Value })
if ($requiredCTest.Count -eq 0) { throw 'No CTest registration contracts found.' }
$permittedSkips = @()
if (-not $RequireNativeResponse) {
    $permittedSkips = @('edr_response_channel_integration_tests','edr_quarantine_restore_native_tests')
}
$ctestArgs = @('--test-dir',$build,'-C','Release','--output-on-failure','--output-junit',$ctestXml)
Invoke-Gate 'ctest' (@('ctest') + $ctestArgs) { Invoke-Checked ctest $ctestArgs } $ctestXml $requiredCTest $permittedSkips
$selftestRules = Join-Path $build 'rules/rules.json'
$selftestAlerts = Join-Path $report 'selftest-alerts.jsonl'
$selftestIncidents = Join-Path $report 'selftest-incidents.jsonl'
$selftestConfig = Join-Path $report 'selftest-config.json'
$selftestConfigData = [ordered]@{
    alerts_path = $selftestAlerts
    eventlog = $false
    rules_path = $selftestRules
    correlation = [ordered]@{ incident_path = $selftestIncidents }
}
[IO.File]::WriteAllText($selftestConfig,
    (ConvertTo-Json -InputObject $selftestConfigData -Depth 4),
    [Text.UTF8Encoding]::new($false))
Invoke-Gate 'selftest' @((Join-Path $build 'edr.exe'),'--selftest','--config',$selftestConfig,'--rules',$selftestRules) {
    Push-Location -LiteralPath (Join-Path $build 'rule-tests')
    try {
        Invoke-Checked powershell.exe @('-NoProfile','-ExecutionPolicy','Bypass',
            '-File',(Join-Path $PSScriptRoot 'ci_gate_tests.ps1'))
        if (-not (Test-Path -LiteralPath $selftestRules -PathType Leaf)) {
            throw "Production rules file is missing: $selftestRules"
        }
        Invoke-Checked (Join-Path $build 'edr.exe') @('--selftest','--config',$selftestConfig,'--rules',$selftestRules)
        Assert-SelftestEvidence -AlertsPath $selftestAlerts -ChainProbe $env:EDR_ALERT_CHAIN_PROBE
    }
    finally { Pop-Location }
}
Invoke-Gate 'native' @((Join-Path $build 'edr_native_tests.exe')) {
    Push-Location -LiteralPath (Join-Path $build 'rule-tests')
    try { Invoke-Checked (Join-Path $build 'edr_native_tests.exe') @() }
    finally { Pop-Location }
}
$consoleXml = Join-Path $report 'console.xml'
Invoke-Gate 'console' @('node','--test','console/*.test.js','console/mcp/test/*.test.mjs') {
    Push-Location -LiteralPath (Join-Path $repo 'console')
    try { Invoke-Checked node @('--test','--test-reporter=spec','--test-reporter=junit',
        '--test-reporter-destination=stdout',"--test-reporter-destination=$consoleXml") }
    finally { Pop-Location }
} $consoleXml
Invoke-Gate 'sigma' @('py','-3.12-64','-m','venv','tests/sigma_to_edr_tests.py','tests/sigma_pipeline_tests.py') {
    # Hermetic gate: an inherited operator PYTHONPATH breaks the py launcher's
    # prefix discovery and must not feed the Sigma tests either.
    $inheritedErrorPreference = $ErrorActionPreference
    $inheritedPythonPath = $env:PYTHONPATH
    $ErrorActionPreference = 'Continue'
    try {
        Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
        $sigmaVenv = Join-Path $build 'sigma-venv'
        Invoke-Checked py @('-3.12-64','-m','venv',$sigmaVenv)
        $sigmaPython = Join-Path $sigmaVenv 'Scripts/python.exe'
        Invoke-Checked $sigmaPython @('-m','pip','--isolated','install','--disable-pip-version-check',
            '--only-binary=:all:','--require-hashes','-r','scripts/requirements-sigma-win-x64.txt')
        foreach ($sigmaArgs in @(
            @('tests/sigma_to_edr_tests.py'),
            @('tests/sigma_pipeline_tests.py',(Join-Path $build 'edr_rule_lint.exe')))) {
            Invoke-Checked $sigmaPython $sigmaArgs
            $sigmaOutput = $script:ciLastCommandOutput
            foreach ($sigmaLine in $sigmaOutput) {
                if ([string]$sigmaLine -match '^OK \(skipped=(\d+)\)') { $script:gateSkipped += [int]$matches[1] }
            }
        }
        if ($script:gateSkipped -ne 0) { throw 'Sigma gate contains skipped tests.' }
    } finally {
        $env:PYTHONPATH = $inheritedPythonPath
        $ErrorActionPreference = $inheritedErrorPreference
    }
}
Invoke-Gate 'readme' @('node','scripts/readme_sync_check.js') { Invoke-Checked node @('scripts/readme_sync_check.js') }
Invoke-Gate 'agents' @('py','-3.12','scripts/agent_config_check.py') { Invoke-Checked py @('-3.12','scripts/agent_config_check.py') }
Invoke-Gate 'agents-tests' @('py','-3.12','tests/agent_config_check_tests.py') {
    Invoke-Checked py @('-3.12','tests/agent_config_check_tests.py')
}
Invoke-Gate 'syslog' @('node','--test','scripts/syslog_verify_receiver.test.js') {
    Invoke-Checked node @('--test','scripts/syslog_verify_receiver.test.js')
}
Invoke-Gate 'sysmon-runner' @('powershell.exe','-File','tests/sysmon_live_runner_tests.ps1') {
    Invoke-Checked powershell.exe @('-NoProfile','-ExecutionPolicy','Bypass','-File','tests/sysmon_live_runner_tests.ps1')
}
Invoke-Gate 'sysmon-probe' @('py','-3.12','tests/sysmon_live_probe_contract_tests.py',(Join-Path $build 'edr_sysmon_live_probe.exe')) {
    Invoke-Checked py @('-3.12','tests/sysmon_live_probe_contract_tests.py',(Join-Path $build 'edr_sysmon_live_probe.exe'))
}
Invoke-Gate 'installer-maintenance' @('powershell.exe','-File','tests/installer_maintenance_tests.ps1') {
    Invoke-Checked powershell.exe @('-NoProfile','-ExecutionPolicy','Bypass','-File','tests/installer_maintenance_tests.ps1')
}
Invoke-Gate 'provenance-tests' @('node','--test','tests/build_provenance.test.js') {
    Invoke-Checked node @('--test','tests/build_provenance.test.js')
}
Invoke-Checked git @('diff','--check')
Invoke-Checked node @('scripts/build_provenance.js','create','--build-dir',$build,
    '--driver-build-dir',$driverBuild,'--driver-path',(Join-Path $driverBuild 'driver/edrdrv.sys'),
    '--source-snapshot',(Join-Path $report 'source-before.json'),
    '--test-results',(Join-Path $report 'test-results.json'),'--output',(Join-Path $report 'build-manifest.json'))
Write-Output "Acceptance artifacts: $report"
