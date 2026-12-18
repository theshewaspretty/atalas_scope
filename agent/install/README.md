# Agent install (no Python on targets)

Targets only need the **binary** + `install.sh` / `install.ps1`.
Python is required only on a **build** machine (or use GitHub Actions Release artifacts).

## Linux

1. Get `infra-agent` (build or download) and `install.sh` into one folder.
2. On the target:

```bash
sudo bash ./install.sh --server inventory.example.com --port 8000 --token 'iit_...' --http
```

Build (on Linux/WSL, not on every target):

```bash
./agent/install/build_linux.sh
# → agent/install/infra-agent
```

## Windows

Copy `InfraAgent.exe` + `install.ps1` to the target (e.g. `C:\Users\server\Desktop\win`).  
Use **Administrator PowerShell** (not plain `cmd`):

```powershell
cd C:\Users\server\Desktop\win
Set-ExecutionPolicy -Scope Process Bypass   # if scripts are blocked

# 1) Enroll (creates %ProgramData%\InfraAgent\agent.json)
.\install.ps1 -Server inventory.example.com -Port 8000 -Token 'iit_...' -Http

# 2) After install succeeds:
.\InfraAgent.exe status
.\InfraAgent.exe run-once
```

`-Http` is required for lab HTTP. Production HTTPS: omit `-Http`, use port 443.  
Running `status` before `install.ps1` fails with “설정 파일이 없습니다” — enroll first.

Build:

```powershell
.\agent\install\build_windows_exe.ps1
# → agent/install/InfraAgent.exe
```

## Ports

Agent opens **no inbound port**. `--port` / `-Port` is the **central server** port only.
