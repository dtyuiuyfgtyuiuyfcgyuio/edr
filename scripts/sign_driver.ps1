[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SignTool,
    [Parameter(Mandatory=$true)][string]$BuildDir,
    [Parameter(Mandatory=$true)][string]$DriverBuildDir,
    [Parameter(Mandatory=$true)][string]$BuildManifest,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-fA-F0-9]{40}$')][string]$SignerThumbprint,
    [Parameter(Mandatory=$true)][string]$OutputDir
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$unsigned = (Resolve-Path -LiteralPath (Join-Path $DriverBuildDir 'driver/edrdrv.sys')).Path
$manifest = (Resolve-Path -LiteralPath $BuildManifest).Path
$signer = (Resolve-Path -LiteralPath $SignTool).Path
$output = [IO.Path]::GetFullPath($OutputDir)
if (Test-Path -LiteralPath $output) { throw 'Choose a new output directory for the signed driver.' }
$manifestHash = (Get-FileHash -LiteralPath $manifest).Hash.ToLowerInvariant()
& node (Join-Path $PSScriptRoot 'build_provenance.js') verify --root $repo --build-dir $BuildDir --manifest $manifest --driver-build-dir $DriverBuildDir --driver-path $unsigned
if ($LASTEXITCODE -ne 0) { throw 'Unsigned build provenance validation failed.' }
$build = Get-Content -LiteralPath $manifest -Raw -Encoding UTF8 | ConvertFrom-Json
New-Item -ItemType Directory -Path $output | Out-Null
$signed = Join-Path $output 'edrdrv.sys'
Copy-Item -LiteralPath $unsigned -Destination $signed
$unsignedHash = (Get-FileHash -LiteralPath $signed).Hash.ToLowerInvariant()
if ($unsignedHash -cne $build.build.driver.artifact.sha256) { throw 'Driver changed during signing input copy.' }
& $signer sign /fd SHA256 /sha1 $SignerThumbprint $signed
if ($LASTEXITCODE -ne 0) { throw 'Driver signing failed.' }
& $signer verify /pa $signed
if ($LASTEXITCODE -ne 0) { throw 'Driver signature verification failed.' }
$sig = Get-AuthenticodeSignature -LiteralPath $signed
$signedHash = (Get-FileHash -LiteralPath $signed).Hash.ToLowerInvariant()
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ine $SignerThumbprint -or
    $signedHash -ceq $unsignedHash -or (Get-FileHash -LiteralPath $manifest).Hash -ine $manifestHash) {
    throw 'Signing output does not match the signing inputs and trusted certificate.'
}
$receipt = [ordered]@{
    schema = 1
    signing = 'test'
    verification = 'signtool-pa-valid'
    build_manifest_sha256 = $manifestHash
    source_digest = $build.source.digest
    driver_variant = $build.build.driver.variant
    unsigned_sha256 = $unsignedHash
    signed_sha256 = $signedHash
    signer_thumbprint = $sig.SignerCertificate.Thumbprint
}
[IO.File]::WriteAllText((Join-Path $output 'driver-signing.json'),
    ($receipt | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
