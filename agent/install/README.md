# Agent quick install

The inventory agent is **read-only** and opens **no inbound ports**.
It only makes outbound HTTPS (or lab HTTP) calls to your central server.
Firewall on the **client**: allow outbound to the server host/port.
Firewall on the **server**: allow inbound HTTPS (e.g. 443 or 8443).

## Windows (recommended)

### Option A — from source (Python already installed)

Admin PowerShell:

```powershell
cd <repo>\agent\install
.\install.ps1 -Server inventory.example.com -Port 8443 -Token 'iit_...'
```

### Option B — single EXE (no Python on the target)

On a build PC:

```powershell
conda activate infra_inventory
.\agent\install\build_windows_exe.ps1
```

Copy `InfraAgent.exe` + `install.ps1` to the target, then:

```powershell
.\install.ps1 -Server inventory.example.com -Port 8443 -Token 'iit_...'
```

This registers a Windows **startup task** (`InfraAgent`) that runs as `SYSTEM`.

## Linux

```bash
sudo ./agent/install/install.sh --server inventory.example.com --port 8443 --token 'iit_...'
```

Creates and enables `infra-agent.service` (systemd).

## Port parameter

| What you want | Flags |
|---|---|
| `https://host:8443` | `--server host --port 8443` |
| Full URL | `--server https://host:8443` (port already in URL) |
| Lab HTTP | `--server 127.0.0.1 --port 8000 --http` |

There is **no agent listen port** to configure on the client.

## Uninstall

```powershell
# Windows
python -m infra_agent service uninstall
# or: InfraAgent.exe service uninstall
```

```bash
# Linux
sudo python3 -m infra_agent service uninstall
```
