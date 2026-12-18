<#
.SYNOPSIS
  Install Infra Inventory Agent on Windows — NO Python required on the target.

.DESCRIPTION
  Place InfraAgent.exe next to this script (from GitHub Releases or build_windows_exe.ps1).

  .\install.ps1 -Server inventory.example.com -Port 8000 -Token 'iit_...' -Http
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [int]$Port = 0,
    [string]$Token,
    [string]$TokenFile,
    [string]$CaFile,
    [switch]$Http,
    [switch]$NoService,
    [switch]$Force,
    [string]$DownloadUrl = $env:INFRA_AGENT_DOWNLOAD_URL,
    [string]$InstallDir = "$(Join-Path $env:ProgramFiles 'InfraAgent')"
)

$ErrorActionPreference = "Stop"

$exeLocal = Join-Path $PSScriptRoot "InfraAgent.exe"
$exe = $null

if (Test-Path $exeLocal) {
    $exe = $exeLocal
    Write-Host "Using local binary: $exe"
} elseif ($DownloadUrl) {
    Write-Host "Downloading agent from $DownloadUrl ..."
    $tmp = Join-Path $env:TEMP "InfraAgent-download.exe"
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $tmp -UseBasicParsing
    $exe = $tmp
} else {
    throw @"
InfraAgent.exe not found next to install.ps1

Build on a Windows machine:
  .\agent\install\build_windows_exe.ps1

Then copy InfraAgent.exe + install.ps1 to the target.
Or pass -DownloadUrl https://github.com/<org>/<repo>/releases/download/<tag>/InfraAgent.exe

Python is intentionally not used on target hosts.
"@
}

New-Item -ItemType Directory -Force $InstallDir | Out-Null
$dest = Join-Path $InstallDir "InfraAgent.exe"
Copy-Item $exe $dest -Force
if ($exe -like "$env:TEMP*") { Remove-Item $exe -Force -ErrorAction SilentlyContinue }

$argsList = @("install", "--server", $Server)
if ($Port -gt 0) { $argsList += "--port", "$Port" }
if ($TokenFile) {
    $argsList += "--token-file", $TokenFile
} elseif ($Token) {
    $env:INFRA_AGENT_TOKEN = $Token
} else {
    throw "Provide -Token or -TokenFile"
}
if ($CaFile) { $argsList += "--ca-file", $CaFile }
if ($Http) { $argsList += "--http", "--allow-insecure-http" }
if ($NoService) { $argsList += "--no-service" }
if ($Force) { $argsList += "--force" }

Write-Host ""
Write-Host "Installing agent (outbound-only; no inbound port on this host)..."
Write-Host "  Binary : $dest"
Write-Host "  Server : $Server$(if ($Port -gt 0) { ":$Port" })"
& $dest @argsList
$code = $LASTEXITCODE
if ($Token) { Remove-Item Env:INFRA_AGENT_TOKEN -ErrorAction SilentlyContinue }
if ($code -ne 0) { exit $code }

Write-Host ""
Write-Host "Done. Useful commands:"
Write-Host "  & '$dest' status"
Write-Host "  & '$dest' service status"
Write-Host "  & '$dest' service uninstall"
Write-Host "  & '$dest' run-once"
