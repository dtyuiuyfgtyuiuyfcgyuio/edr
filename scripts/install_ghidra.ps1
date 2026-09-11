[CmdletBinding()]
param(
    [string] $InstallRoot = (Join-Path $PSScriptRoot '..\tools\ghidra'),
    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$workspaceRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$toolsRoot = [System.IO.Path]::GetFullPath((Join-Path $workspaceRoot 'tools'))
$InstallRoot = [System.IO.Path]::GetFullPath($InstallRoot)
$toolsPrefix = $toolsRoot.TrimEnd('\') + '\'

if (-not $InstallRoot.StartsWith($toolsPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "InstallRoot must be a child of $toolsRoot"
}

$savedErrorActionPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$javaOutput = & java -version 2>&1
$javaExitCode = $LASTEXITCODE
$ErrorActionPreference = $savedErrorActionPreference
if ($javaExitCode -ne 0) {
    throw "Java version check failed with exit code $javaExitCode"
}
$javaVersion = ($javaOutput | ForEach-Object { $_.ToString() } | Select-Object -First 1) -join ''
if ($javaVersion -notmatch 'version "([0-9]+)') {
    throw 'Unable to determine the installed Java version.'
}
if ([int] $Matches[1] -lt 21) {
    throw 'Ghidra 12 requires a 64-bit Java 21 or newer runtime.'
}

$downloader = Join-Path $workspaceRoot 'tools\ghidra-mcp\scripts\download-ghidra.mjs'
$downloadsRoot = Join-Path $toolsRoot 'downloads'
New-Item -ItemType Directory -Path $downloadsRoot -Force | Out-Null

$downloadOutput = & node $downloader $downloadsRoot
if ($LASTEXITCODE -ne 0) {
    throw 'The official Ghidra download or checksum verification failed.'
}
$download = ($downloadOutput -join '') | ConvertFrom-Json
$archivePath = [System.IO.Path]::GetFullPath([string] $download.archive_path)
if (-not $archivePath.StartsWith(($downloadsRoot.TrimEnd('\') + '\'), [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'Downloader returned an archive outside the expected tools directory.'
}

if (Test-Path -LiteralPath $InstallRoot) {
    if (-not $Force) {
        throw "Ghidra is already installed at $InstallRoot. Use -Force to keep it as a backup and install again."
    }
    $backup = "$InstallRoot.backup-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    if (Test-Path -LiteralPath $backup) {
        throw "Backup destination already exists: $backup"
    }
    Move-Item -LiteralPath $InstallRoot -Destination $backup
    Write-Output "Existing installation moved to $backup"
}

$stagingRoot = Join-Path $toolsRoot ".ghidra-stage-$([guid]::NewGuid().ToString('N'))"
try {
    New-Item -ItemType Directory -Path $stagingRoot | Out-Null
    Expand-Archive -LiteralPath $archivePath -DestinationPath $stagingRoot

    $candidates = @(
        Get-ChildItem -LiteralPath $stagingRoot -Directory |
            Where-Object {
                Test-Path -LiteralPath (Join-Path $_.FullName 'ghidraRun.bat') -PathType Leaf
            }
    )
    if ($candidates.Count -ne 1) {
        throw 'The verified archive did not contain exactly one Ghidra installation directory.'
    }
    if (-not (Test-Path -LiteralPath (Join-Path $candidates[0].FullName 'support\analyzeHeadless.bat') -PathType Leaf)) {
        throw 'The verified archive did not contain the Ghidra headless analyzer.'
    }

    $launchProperties = Join-Path $candidates[0].FullName 'support\launch.properties'
    $javaExecutable = (Get-Command java -ErrorAction Stop).Source
    $javaHome = Split-Path -Parent (Split-Path -Parent $javaExecutable)
    $javaCompiler = Join-Path $javaHome 'bin\javac.exe'
    if (-not (Test-Path -LiteralPath $javaCompiler -PathType Leaf)) {
        throw 'Ghidra MCP query module installation requires a full JDK with javac.'
    }
    $portableJavaHome = $javaHome.Replace('\', '/')
    $portableState = ([System.IO.Path]::GetFullPath(
        (Join-Path $workspaceRoot 'tools\ghidra-mcp\state')
    )).Replace('\', '/')
    $launchText = [System.IO.File]::ReadAllText($launchProperties)
    $launchReplacements = [ordered]@{
        'JAVA_HOME_OVERRIDE=' = "JAVA_HOME_OVERRIDE=$portableJavaHome"
        '#VMARGS=-Dapplication.settingsdir=' = "VMARGS=-Dapplication.settingsdir=$portableState/settings"
        '#VMARGS=-Dapplication.cachedir=' = "VMARGS=-Dapplication.cachedir=$portableState/cache"
        '#VMARGS=-Dapplication.tempdir=' = "VMARGS=-Dapplication.tempdir=$portableState/temporary"
    }
    foreach ($entry in $launchReplacements.GetEnumerator()) {
        if (-not $launchText.Contains($entry.Key)) {
            throw "Ghidra launch property marker was not found: $($entry.Key)"
        }
        $launchText = $launchText.Replace($entry.Key, $entry.Value)
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($launchProperties, $launchText, $utf8NoBom)
    $queryBuilder = Join-Path $workspaceRoot 'tools\ghidra-mcp\scripts\Build-GhidraQuery.ps1'
    if (-not (Test-Path -LiteralPath $queryBuilder -PathType Leaf)) {
        throw "Ghidra MCP query module builder was not found: $queryBuilder"
    }
    & $queryBuilder -GhidraInstallDir $candidates[0].FullName -JavaHome $javaHome
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to build the Ghidra MCP query module.'
    }
    Move-Item -LiteralPath $candidates[0].FullName -Destination $InstallRoot

    $record = [ordered]@{
        repository = [string] $download.repository
        tag_name = [string] $download.tag_name
        published_at = [string] $download.published_at
        release_url = [string] $download.release_url
        asset_name = [string] $download.asset_name
        asset_size = [long] $download.asset_size
        digest = [string] $download.digest
        installed_at = [DateTime]::UtcNow.ToString('o')
        java = $javaVersion
        java_home = $javaHome
        query_backend = 'GhidraLaunchable'
        query_class = 'Ghidra\Extensions\GhidraMcpQuery\bin\main\GhidraMcpQuery.class'
        query_source_sha256 = (Get-FileHash -LiteralPath (Join-Path $workspaceRoot 'tools\ghidra-mcp\ghidra_scripts\GhidraMcpQuery.java') -Algorithm SHA256).Hash.ToLowerInvariant()
        query_module = 'GhidraMcpQuery'
        state_dir = $portableState
    }
    $record | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $InstallRoot 'ghidra-install.json') -Encoding UTF8
}
finally {
    if (Test-Path -LiteralPath $stagingRoot) {
        Remove-Item -LiteralPath $stagingRoot -Recurse -Force
    }
}

Write-Output "Installed $($download.tag_name) at $InstallRoot"
Write-Output "Verified $($download.digest)"

