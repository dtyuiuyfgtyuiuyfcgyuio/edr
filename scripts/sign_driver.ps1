# sign_driver.ps1 - create a self-signed test code-signing cert and sign the
# freshly built EDR driver variants so they load under Windows test-signing.
# Requires EDR_SIGN_PFX_PASSWORD (the test PFX password; never stored in the repo).
$ErrorActionPreference = "Stop"
$base     = "C:\Users\111\edr\driver"
$build    = Join-Path $env:TEMP "edr_build"
$signtool = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe"
$pwPlain  = $env:EDR_SIGN_PFX_PASSWORD
if (-not $pwPlain) {
    throw "EDR_SIGN_PFX_PASSWORD is not set. The test signing PFX password is never stored in this repo; export it in the host shell before running this script."
}

Write-Host "[1] create test code-signing cert in CurrentUser\My"
$cert = New-SelfSignedCertificate -Type CodeSigningCert `
    -Subject "CN=EDR Test Signing" -FriendlyName "EDR Test Signing" `
    -CertStoreLocation "cert:\CurrentUser\My" `
    -NotAfter (Get-Date).AddYears(10)
Write-Host "    thumbprint: $($cert.Thumbprint)"

$pw = ConvertTo-SecureString -String $pwPlain -Force -AsPlainText
Write-Host "[2] export pfx + cer"
Export-PfxCertificate      -Cert $cert -FilePath "$base\edr_test_signing.pfx" -Password $pw
Export-Certificate        -Cert $cert -FilePath "$base\edr_test_signing.cer"
Write-Host "    wrote edr_test_signing.pfx / .cer"

Write-Host "[3] sign + verify all variants"
foreach ($f in @("edr_all.sys","edr_wfp.sys","edr_minifilter.sys","edr_none.sys")) {
    $sys = Join-Path $build $f
    & $signtool sign /fd sha256 /f "$base\edr_test_signing.pfx" /p $pwPlain $sys
    if ($LASTEXITCODE -ne 0) { throw "sign failed: $f" }
    & $signtool verify /pa $sys
    Write-Host "--- signed+verified $f ---"
}
Write-Host "[done]"
