$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\start.ps1')

function Assert-Equal {
    param([string]$Name, [string]$Expected, [string]$Actual)
    if ($Expected -cne $Actual) {
        throw "$Name failed: expected '$Expected', got '$Actual'."
    }
    Write-Host "PASS $Name"
}

$dashboard = Resolve-ConsoleDashboardUri -PortValue '9443' -TlsCertFile 'cert.pem' -BindHost '::'
Assert-Equal 'launcher preserves TLS, configured port, and IPv6 loopback' 'https://[::1]:9443/' $dashboard.AbsoluteUri
$arguments = Get-TrayLaunchArguments $dashboard
Assert-Equal 'launcher passes its resolved dashboard URL to tray' "--console-url=$($dashboard.AbsoluteUri)" $arguments

$plainDashboard = Resolve-ConsoleDashboardUri -PortValue '8091' -TlsCertFile '' -BindHost '0.0.0.0'
Assert-Equal 'launcher maps IPv4 wildcard to loopback dashboard' 'http://127.0.0.1:8091/' $plainDashboard.AbsoluteUri
Assert-Equal 'tray receives the same HTTP dashboard URL' "--console-url=$($plainDashboard.AbsoluteUri)" (Get-TrayLaunchArguments $plainDashboard)

Write-Host 'All launcher tests passed.'
