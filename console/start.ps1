$ErrorActionPreference = 'Stop'

function Resolve-ConsoleDashboardUri {
    param(
        [string]$PortValue = $env:PORT,
        [string]$TlsCertFile = $env:EDR_CONSOLE_TLS_CERT_FILE,
        [string]$BindHost = $env:EDR_BIND_HOST
    )

    $port = 8080
    if ($PortValue -and (-not [int]::TryParse($PortValue, [ref]$port) -or $port -lt 1 -or $port -gt 65535)) {
        throw 'PORT must be a TCP port from 1 to 65535.'
    }
    $scheme = if ($TlsCertFile) { 'https' } else { 'http' }
    $address = if ($BindHost) { $BindHost } else { '127.0.0.1' }
    if ($address -eq '0.0.0.0') { $address = '127.0.0.1' }
    if ($address -eq '::') { $address = '::1' }
    return [UriBuilder]::new($scheme, $address, $port).Uri
}

function Get-TrayLaunchArguments {
    param([Parameter(Mandatory)][uri]$Dashboard)
    return '--console-url=' + $Dashboard.AbsoluteUri
}

function Start-Console {
    $dashboard = Resolve-ConsoleDashboardUri
    $node = (Get-Command node.exe -CommandType Application).Source
    $backend = Start-Process -FilePath $node -ArgumentList 'server.js' -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru
    try {
        if ($backend.WaitForExit(1500)) {
            throw "EDR console exited during startup (code $($backend.ExitCode)). Run node server.js to see diagnostics."
        }
        Start-Process -FilePath $dashboard.AbsoluteUri
        $tray = @(
            'tray/bin/Release/net10.0-windows/EdrTray.exe'
            'tray/bin/Debug/net10.0-windows/EdrTray.exe'
            'tray/bin/Release/net10.0-windows/EdrTray.dll'
        ) | ForEach-Object { Join-Path $PSScriptRoot $_ } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if ($tray -like '*.exe') {
            Start-Process -FilePath $tray -ArgumentList (Get-TrayLaunchArguments $dashboard) -WindowStyle Hidden
        } elseif ($tray) {
            Start-Process -FilePath 'dotnet.exe' -ArgumentList (@('"' + $tray + '"') + (Get-TrayLaunchArguments $dashboard)) -WindowStyle Hidden
        }
        Write-Host "Dashboard: $dashboard"
        $null = Read-Host 'Press Enter to stop this EDR console'
    } finally {
        try {
            if (-not $backend.HasExited) {
                try { $backend.Kill() }
                catch [InvalidOperationException] { if (-not $backend.HasExited) { throw } }
                $backend.WaitForExit()
            }
        } finally {
            $backend.Dispose()
        }
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    Start-Console
}
