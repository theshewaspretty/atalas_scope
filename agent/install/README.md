# Agent install (no Python on targets)

Targets only need the **binary** + `install.sh` / `install.ps1`.
Python is required only on a **build** machine (or use GitHub Actions Release artifacts).

## Linux

1. Get `infra-agent` (build or download) and `install.sh` into one folder.
2. On the target:

```bash
sudo bash ./install.sh --server 10.160.102.252 --port 8000 --token 'iit_...' --http
```

Build (on Linux/WSL, not on every target):

```bash
./agent/install/build_linux.sh
# → agent/install/infra-agent
```

## Windows

```powershell
.\install.ps1 -Server 10.160.102.252 -Port 8000 -Token 'iit_...' -Http
```

Build:

```powershell
.\agent\install\build_windows_exe.ps1
# → agent/install/InfraAgent.exe
```

## Ports

Agent opens **no inbound port**. `--port` / `-Port` is the **central server** port only.
