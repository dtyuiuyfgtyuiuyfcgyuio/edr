[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $Executable,
    [ValidateSet('quick', 'baseline', 'overload', 'disconnect', 'all')]
    [string] $Scenario = 'quick',
    [string] $Rules,
    [string] $Baseline,
    [string] $EvidenceDirectory
)

$ErrorActionPreference = 'Stop'
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if ([string]::IsNullOrWhiteSpace($Rules)) {
    $Rules = Join-Path $repoRoot 'rules\rules.json'
}
if ([string]::IsNullOrWhiteSpace($Baseline)) {
    $Baseline = Join-Path $repoRoot 'tests\fixtures\load-baseline.json'
}
if ([string]::IsNullOrWhiteSpace($EvidenceDirectory)) {
    $EvidenceDirectory = Join-Path $repoRoot 'edr-load-evidence'
}
$resolvedExe = (Resolve-Path -LiteralPath $Executable).Path
$resolvedRules = (Resolve-Path -LiteralPath $Rules).Path
$resolvedBaseline = (Resolve-Path -LiteralPath $Baseline).Path
$resolvedEvidence = [System.IO.Path]::GetFullPath($EvidenceDirectory)
New-Item -ItemType Directory -Force -Path $resolvedEvidence | Out-Null

$scenarios = if ($Scenario -eq 'all') {
    @('quick', 'baseline', 'overload', 'disconnect')
} else {
    @($Scenario)
}

foreach ($item in $scenarios) {
    Write-Host "Running EDR pipeline load scenario: $item"
    & $resolvedExe '--scenario' $item '--baseline' $resolvedBaseline `
        '--rules' $resolvedRules '--evidence-dir' $resolvedEvidence
    if ($LASTEXITCODE -ne 0) {
        throw "EDR pipeline load scenario '$item' failed with exit code $LASTEXITCODE"
    }
}

Write-Host "Load evidence directory: $resolvedEvidence"
