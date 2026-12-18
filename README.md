# Infra Inventory

**See every server. Know what is actually vulnerable.**

Self-hosted CMDB + ITAM + vulnerability management for on-prem and cloud VPC fleets.
Read-only agents collect inventory; the web UI maps topology and matches NVD / CVSS / CISA KEV / KISA / EOL — uncertain matches stay labeled **needs review**.

[**Demo page**](demo/index.html) · [GitHub Pages](#github-pages-demo) · [한국어](docs/README.ko.md) · [中文](docs/README.zh.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Agent install](agent/install/README.md)

**GitHub Topics:** `infrastructure` · `inventory` · `devops` · `self-hosted` · `cloud` · `asset-management`

<p align="center">
  <img src="docs/screenshots/demo.gif" alt="Infra Inventory demo (≈40s)" width="900" />
</p>

<p align="center"><em>~40s walkthrough — Dashboard → Topology → Servers → CVSS → Agents</em><br/>
<a href="docs/screenshots/demo.mp4">Download MP4</a></p>

---

## Screenshots

| Dashboard | Unified topology |
| :---: | :---: |
| <img src="docs/screenshots/01-dashboard.png" width="420" alt="Dashboard" /> | <img src="docs/screenshots/02-topology.png" width="420" alt="Topology" /> |
| **Server inventory** | **CVSS findings** |
| <img src="docs/screenshots/03-servers.png" width="420" alt="Servers" /> | <img src="docs/screenshots/04-vulnerabilities.png" width="420" alt="Vulnerabilities" /> |

<p align="center">
  <img src="docs/screenshots/05-agents.png" width="720" alt="Agent management" />
  <br/><em>Agent management — enrollment tokens & one-click install commands</em>
</p>

> Screenshots include labeled **sample** servers for demo context. Your real agents are tagged separately (`data_source=agent`).

---

## Quick start (Docker — recommended)

```bash
git clone https://github.com/<YOUR_ORG>/infra-inventory.git
cd infra-inventory

export POSTGRES_PASSWORD='change-me-to-a-strong-secret'
docker compose up --build -d

# open the UI
open http://127.0.0.1:8000   # or browse manually
```

**First login**

| | |
|---|---|
| Username | `admin` |
| Password | from the data volume |

```bash
docker compose exec app cat /app/backend/data/initial_admin_password.txt
```

Change the password on first login, then delete that file inside the volume.

Optional `.env` next to compose (never commit it):

```bash
POSTGRES_PASSWORD=...
APP_PORT=8000
INFRA_NVD_API_KEY=...                 # faster NVD sync
INFRA_REQUIRE_HTTPS_FOR_AGENTS=true   # production behind TLS
```

Stop / reset:

```bash
docker compose down          # keep volumes
docker compose down -v       # wipe DB + keys (destructive)
```

---

## Quick start (conda / local)

```bash
conda env create -f environment.yml
conda activate infra_inventory
cd frontend && npm install && npm run build && cd ..
cp backend/.env.example backend/.env
./scripts/run_backend.ps1            # Windows → http://127.0.0.1:8000
# ./scripts/run_backend.sh           # Linux/macOS
```

---

## Install agents (clients)

Agents are **read-only**, open **no inbound port**, and need **no Python on the target**.
Copy the prebuilt binary + install script only.

1. UI → **Agent Management → Issue enrollment token** (`iit_…` shown once)
2. Put these files on the target (from `agent/install/` or GitHub Release):

| OS | Files |
|---|---|
| Linux | `infra-agent` + `install.sh` |
| Windows | `InfraAgent.exe` + `install.ps1` |

**Linux** (root):

```bash
cd /path/to/agent/install
sudo bash ./install.sh --server inventory.example.com --port 8443 --token 'iit_...'
# lab HTTP:
sudo bash ./install.sh --server inventory.example.com --port 8000 --token 'iit_...' --http

infra-agent status
infra-agent run-once
```

**Windows** — copy `InfraAgent.exe` + `install.ps1` to a folder (e.g. `C:\Users\server\Desktop\win`), then use **Administrator PowerShell** (not plain `cmd`):

```powershell
cd C:\Users\server\Desktop\win

# If scripts are blocked, run once in this session:
Set-ExecutionPolicy -Scope Process Bypass

# 1) Enroll + register startup task (creates %ProgramData%\InfraAgent\agent.json)
#    -Server / -Port = central inventory server
#    -Token = from web UI (Agent Management → issue token), starts with iit_
#    -Http is required when the server is plain HTTP (lab)
.\install.ps1 -Server inventory.example.com -Port 8000 -Token 'iit_...' -Http

# HTTPS production example (no -Http):
# .\install.ps1 -Server inventory.example.com -Port 443 -Token 'iit_...'

# 2) Only after install/enroll succeeds:
.\InfraAgent.exe status
.\InfraAgent.exe run-once
```

> `.\InfraAgent.exe status` before `install.ps1` fails with “설정 파일이 없습니다” — that is expected. Enroll first.

Build binaries on a build PC / CI (not on every target):  
`./agent/install/build_linux.sh` · `.\agent\install\build_windows_exe.ps1`  
Details: [agent/install/README.md](agent/install/README.md)

---

## Features

| Area | What you get |
|---|---|
| Inventory | OS, hardware, network, ports, processes, services, software, packages, accounts, middleware, DB — search / filter / Excel |
| Topology | On-Prem + VPCs; **confirmed** vs **inferred** links drawn differently |
| Vulnerabilities | NVD · CVSS · CISA KEV · KISA · EOL; uncertain → **needs review** |
| Agents | Token enrollment, HMAC auth, intervals, revoke; Windows startup task / Linux systemd |
| Reports | Excel + PDF packs; sample vs real data can be separated |
| Security | RBAC (admin/operator/viewer), audit log, TLS-ready agent channel |

Design docs: [Architecture](docs/ARCHITECTURE.md) · [DB schema](docs/DB_SCHEMA.md) · [API](docs/API.md) · [UI](docs/UI_DESIGN.md)

---

## Roadmap

| Status | Item |
|---|---|
| Done | Agent inventory + history, topology, NVD/KEV/KISA/EOL matching, remediation UI, reports, Docker Compose |
| Next | Signed Windows agent packages / MSI, Linux packages (deb/rpm), hardened production Helm chart |
| Next | Stronger distro-aware package matching (backports), Windows optional-feature coverage |
| Later | Broader live cloud connectors (AWS/Azure/GCP) with least-privilege IAM templates |
| Later | Multi-node scheduler queue (Redis/RQ or similar), SSO (OIDC/SAML) |

Honest limits today: Linux / Windows Server SKUs and most middleware detectors are covered by code + unit tests; not every SKU has been live-validated. PostgreSQL via Compose is the intended prod path — validate backups and TLS in your environment.

---

## GitHub Pages (demo)

Static marketing/demo site (screenshots + quick start). No API keys, no private IPs.

1. Commit and push `demo/`, root `index.html`, and `.nojekyll` to `master` (or `main`).
2. GitHub → **Settings → Pages**
3. **Build and deployment**
   - Source: **Deploy from a branch**
   - Branch: `master` (or `main`)
   - Folder: **`/` (root)** ← not `/docs`
4. Save. After 1–2 minutes open:

```text
https://theshewaspretty.github.io/atalas_scope/
https://theshewaspretty.github.io/atalas_scope/demo/
```

5. Optional: repo **About → Website**에 위 URL을 넣습니다.

Local preview (optional):

```powershell
cd <repo-root>
python -m http.server 8080
# http://127.0.0.1:8080/demo/
```

> Pages는 **정적 데모**만 호스팅합니다. 실제 앱(API·Agent·DB)은 Docker/서버에서 따로 실행하세요.

---

## Contributing

See **[CONTRIBUTING.md](CONTRIBUTING.md)** for setup, tests, and PR expectations.  
Never commit `backend/data/`, `backend/.env`, `*.key`, or `agent.json` — see [SECURITY.md](SECURITY.md).

```bash
cd backend && python -m pytest tests -q
cd ../agent && python -m pytest tests -q
cd ../frontend && npm run build
```

---

## License

[MIT](LICENSE) — free to use, modify, and distribute. Contributions are welcome under the same license.

---

## Suggested GitHub repository topics

When you publish the repo, add:

`infrastructure` `inventory` `devops` `self-hosted` `cloud` `asset-management` `cmdb` `vulnerability-management` `fastapi` `react`
