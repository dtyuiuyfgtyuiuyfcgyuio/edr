# fix_toolset_libs.ps1 - Machine remediation for this box's stripped toolsets.
#
# Symptom fixed: every CRT link fails with LNK1104 (OLDNAMES.lib, then
# vcruntimed.lib), which also breaks CMake compiler detection; and WDK
# 10.0.26100.0 kernel compiles fail C1083 on specstrings_strict.h.
#
# Cause: on THIS machine, the MSVC 14.44 lib\x64 folder lacks three libs that
# exist in its own lib\onecore\x64, and the 26100 SDK shared include folder
# lacks specstrings_strict.h (present in the 22621 SDK). Whether this is the
# current shipping layout or a stripped install is unverified - this script
# remediates the local machine either way. It must be re-run if a new toolset
# versioned directory appears after a VS update.
#
# Requires: elevated PowerShell (writes under Program Files).
# Idempotent: skips files that already exist.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$msvcRoot = 'C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207'
$kits     = 'C:\Program Files (x86)\Windows Kits\10'

$copies = @(
    @{ Src = "$msvcRoot\lib\onecore\x64\oldnames.lib";                 Dst = "$msvcRoot\lib\x64\OLDNAMES.lib" },
    @{ Src = "$msvcRoot\lib\onecore\x64\vcruntimed.lib";               Dst = "$msvcRoot\lib\x64\vcruntimed.lib" },
    @{ Src = "$msvcRoot\lib\onecore\x64\legacy_stdio_definitions.lib"; Dst = "$msvcRoot\lib\x64\legacy_stdio_definitions.lib" },
    @{ Src = "$kits\Include\10.0.22621.0\shared\specstrings_strict.h"; Dst = "$kits\Include\10.0.26100.0\shared\specstrings_strict.h" }
)

foreach ($c in $copies) {
    if (Test-Path -LiteralPath $c.Dst) {
        Write-Host "[skip] exists: $($c.Dst)"
        continue
    }
    if (-not (Test-Path -LiteralPath $c.Src)) {
        Write-Warning "source missing, not copied: $($c.Src)"
        continue
    }
    Copy-Item -LiteralPath $c.Src -Destination $c.Dst
    Write-Host "[copy] $($c.Src) -> $($c.Dst)"
}

# Functional proof: a bare hello world must compile and link with plain
# vcvars64 (no LIB tricks).
$hello = Join-Path $env:TEMP 'edr_toolset_check.c'
$exe   = Join-Path $env:TEMP 'edr_toolset_check.exe'
Set-Content -LiteralPath $hello -Value 'int main(void){return 0;}' -Encoding ascii
$vcvars = 'C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
cmd /c "`"$vcvars`" >nul 2>&1 && cl /nologo `"$hello`" /Fe:`"$exe`" >nul 2>&1"
if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $exe)) {
    Write-Host '[ok] hello-world compile+link passed (toolset remediation works)'
    Remove-Item -LiteralPath $hello, $exe -Force -ErrorAction SilentlyContinue
} else {
    Write-Error 'hello-world compile+link FAILED after remediation'
}
