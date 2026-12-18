<#
.SYNOPSIS
  Build a single-file InfraAgent.exe with PyInstaller (Windows).

.DESCRIPTION
  Output: agent\dist\InfraAgent.exe  (and a copy under agent\install\InfraAgent.exe)

  Requires: conda env infra_inventory (or any Python with pyinstaller + psutil).

  Example:
    conda activate infra_inventory
    .\agent\install\build_windows_exe.ps1
#>
[CmdletBinding()]
param(
    [string]$Python = ""
)
$ErrorActionPreference = "Stop"
$agentDir = Split-Path -Parent $PSScriptRoot
$root = Split-Path -Parent $agentDir

function Find-Python {
    if ($Python -and (Test-Path $Python)) { return $Python }
    $c = Get-Command python -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    throw "python not found"
}

$py = Find-Python
Write-Host "Building with $py"
& $py -m pip install -q "pyinstaller>=6.0" -r (Join-Path $agentDir "requirements.txt")

$spec = Join-Path $PSScriptRoot "InfraAgent.spec"
$work = Join-Path $agentDir "build"
$dist = Join-Path $agentDir "dist"
New-Item -ItemType Directory -Force $work, $dist | Out-Null

Push-Location $agentDir
try {
    & $py -m PyInstaller --noconfirm --clean --distpath $dist --workpath $work $spec
} finally {
    Pop-Location
}

$built = Join-Path $dist "InfraAgent.exe"
if (-not (Test-Path $built)) { throw "Build failed: $built missing" }
Copy-Item $built (Join-Path $PSScriptRoot "InfraAgent.exe") -Force
Write-Host ""
Write-Host "OK: $built"
Write-Host "Also copied to: $(Join-Path $PSScriptRoot 'InfraAgent.exe')"
Write-Host "Ship with install.ps1 for one-command enrollment on target hosts."
