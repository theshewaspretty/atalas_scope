<#
.SYNOPSIS
  Install Infra Inventory Agent on Windows (one command).

.DESCRIPTION
  The agent is read-only and opens NO inbound ports. It only connects outbound
  to your inventory server. Use -Port to set the server port quickly.

  Examples:
    # From a cloned repo (admin PowerShell recommended)
    .\agent\install\install.ps1 -Server inventory.example.com -Port 8443 -Token 'iit_...'

    # Full URL
    .\agent\install\install.ps1 -Server 'https://inventory.example.com:8443' -TokenFile .\token.txt

    # Local lab (HTTP only)
    .\agent\install\install.ps1 -Server 127.0.0.1 -Port 8000 -Http -Token 'iit_...'

.PARAMETER Server
  Hostname or full URL of the inventory server.

.PARAMETER Port
  Server port. Applied only when -Server has no scheme port yet.

.PARAMETER Token / TokenFile
  Enrollment token from the web UI (Agent Management → issue token).

.PARAMETER Http
  Use http:// (lab only). Production must use HTTPS.

.PARAMETER CaFile
  PEM file for a private/corporate CA.

.PARAMETER NoService
  Enroll only; do not register the Windows startup task.

.PARAMETER Force
  Overwrite an existing agent registration.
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
    [string]$Python = ""
)

$ErrorActionPreference = "Stop"

function Find-Python {
    if ($Python -and (Test-Path $Python)) { return $Python }
    foreach ($c in @(
        "python",
        "$env:LOCALAPPDATA\anaconda3\envs\infra_inventory\python.exe",
        "$env:USERPROFILE\anaconda3\envs\infra_inventory\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe"
    )) {
        try {
            $p = Get-Command $c -ErrorAction SilentlyContinue
            if ($p) { return $p.Source }
            if (Test-Path $c) { return $c }
        } catch {}
    }
    throw "Python 3.11+ not found. Install Python or pass -Python path\to\python.exe"
}

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)  # repo root when script is agent/install/
$agentDir = Join-Path $root "agent"
if (-not (Test-Path (Join-Path $agentDir "infra_agent"))) {
    # Script may be copied alone next to a built exe — fall back to PATH / current dir.
    $agentDir = $PSScriptRoot
}

$py = Find-Python
Write-Host "Python : $py"
Write-Host "Agent  : $agentDir"

# Prefer frozen exe if present next to this script.
$exe = Join-Path $PSScriptRoot "InfraAgent.exe"
$useExe = Test-Path $exe

$env:PYTHONPATH = if ($env:PYTHONPATH) { "$agentDir;$env:PYTHONPATH" } else { $agentDir }

$argsList = @()
if ($useExe) {
    $cmd = $exe
    $argsList += "install"
} else {
    $cmd = $py
    $argsList += "-m", "infra_agent", "install"
}

$argsList += "--server", $Server
if ($Port -gt 0) { $argsList += "--port", "$Port" }
if ($TokenFile) {
    $argsList += "--token-file", $TokenFile
} elseif ($Token) {
    $env:INFRA_AGENT_TOKEN = $Token
} else {
    throw "Provide -Token or -TokenFile (from the web UI enrollment token)."
}
if ($CaFile) { $argsList += "--ca-file", $CaFile }
if ($Http) { $argsList += "--http", "--allow-insecure-http" }
if ($NoService) { $argsList += "--no-service" }
if ($Force) { $argsList += "--force" }

Write-Host ""
Write-Host "Installing agent (outbound-only; no inbound port on this host)..."
Write-Host "  Server : $Server$(if ($Port -gt 0) { ":$Port" })"
& $cmd @argsList
$code = $LASTEXITCODE
if ($Token) { Remove-Item Env:INFRA_AGENT_TOKEN -ErrorAction SilentlyContinue }
if ($code -ne 0) { exit $code }

Write-Host ""
Write-Host "Done. Useful commands:"
if ($useExe) {
    Write-Host "  $exe status"
    Write-Host "  $exe service status"
    Write-Host "  $exe service uninstall"
} else {
    Write-Host "  cd $agentDir; $py -m infra_agent status"
    Write-Host "  $py -m infra_agent service status"
    Write-Host "  $py -m infra_agent service uninstall"
}
