# Infra Inventory

**Integrated IT asset inventory (CMDB + ITAM) and vulnerability management platform.**

Collect OS / hardware / network / process / service / software / middleware / database inventory from on-premises and cloud VPC servers with a **read-only agent**, manage it in a web UI, and match products/versions against **NVD CVE**, **CVSS**, **CISA KEV**, **KISA Boho (보호나라)**, and **EOL** feeds.

| Language | Guide |
|---|---|
| English | this file |
| 한국어 | [docs/README.ko.md](docs/README.ko.md) |
| 中文 | [docs/README.zh.md](docs/README.zh.md) |

Design docs: [Architecture](docs/ARCHITECTURE.md) · [DB schema](docs/DB_SCHEMA.md) · [API](docs/API.md) · [UI](docs/UI_DESIGN.md) · [Agent install](agent/install/README.md) · [Security](SECURITY.md)

---

## Important: secrets stay private

This repository is intended for **public GitHub**. The following are **never** committed (see `.gitignore` and [SECURITY.md](SECURITY.md)):

- `backend/.env`, `backend/data/` (database, `secret.key`, `encryption.key`, admin password file)
- `agent.json` / enrollment tokens (`iit_…`)
- TLS private keys, cloud credentials, NVD API keys

Always copy `backend/.env.example` → `backend/.env` on each machine and fill secrets locally (or inject via your secret manager).

---

## Features

1. **Inventory tables** — servers, OS, hardware, network, ports, processes, services, software, packages, accounts, middleware, databases (search / filter / sort / pagination / Excel).
2. **Unified topology** — On-Prem + VPCs; confirmed vs inferred links are drawn differently.
3. **Vulnerability findings** — version-aware matching; uncertain results are labeled **needs review**.
4. **Agent management** — enrollment tokens, per-agent HMAC auth, intervals, revoke.
5. **Reports** — Excel + PDF packs; sample vs real data can be separated.
6. **RBAC + audit** — admin / operator / viewer; data-access audit log.

Agent characteristics:

- **Read-only** collection (no remote command execution, no auto-patch).
- **No inbound port** on the client — only outbound HTTPS to your server.
- Passwords/tokens in process args are masked before upload.

---

## Architecture (short)

```text
[Windows/Linux Agent] --HTTPS--> [Reverse proxy / TLS] --> [FastAPI backend]
                                                              |-- PostgreSQL (prod) or SQLite (lab)
                                                              |-- serves React UI (frontend/dist)
                                                              |-- NVD / KEV / KISA / EOL sync
```

```text
infra_inventory/
├─ environment.yml          # conda env (Python 3.11)
├─ backend/                 # FastAPI API + matching + scheduler + reports
│  ├─ .env.example          # public template — copy to .env (private)
│  └─ data/                 # RUNTIME ONLY — gitignored
├─ agent/                   # collection agent + plugins
│  └─ install/              # install.ps1 / install.sh / Windows EXE build
├─ frontend/                # React + TypeScript + Tailwind
├─ scripts/                 # run helpers
└─ docs/                    # design + localized READMEs
```

---

## 1. Prerequisites

| Tool | Notes |
|---|---|
| Conda / Miniconda | Python 3.11 env from `environment.yml` |
| Node.js 18+ (20 recommended) | frontend build |
| Git | clone |
| (Prod) PostgreSQL 16 | optional; SQLite works for single-node lab |
| (Prod) Reverse proxy with TLS | Nginx, Caddy, ALB, … |

---

## 2. Install the platform (server)

```bash
git clone https://github.com/<YOUR_ORG>/infra-inventory.git
cd infra-inventory

conda env create -f environment.yml
conda activate infra_inventory

cd frontend
npm install
npm run build
cd ..

cp backend/.env.example backend/.env
# edit backend/.env — see section 3
```

### Windows

```powershell
conda activate infra_inventory
.\scripts\run_backend.ps1                 # http://127.0.0.1:8000
.\scripts\run_backend.ps1 -BindHost 0.0.0.0 -Port 8000   # LAN lab only
```

### Linux / macOS

```bash
conda activate infra_inventory
chmod +x scripts/run_backend.sh
./scripts/run_backend.sh                  # 127.0.0.1:8000
# or: BIND_HOST=0.0.0.0 PORT=8000 ./scripts/run_backend.sh
```

Open **http://127.0.0.1:8000**

- First login user: `admin`
- Password: written once to `backend/data/initial_admin_password.txt` (change on first login, then delete the file)
- API docs: `/docs`

---

## 3. Configuration (`.env`)

Copy `backend/.env.example` → `backend/.env`. Common keys:

| Variable | Purpose |
|---|---|
| `INFRA_DATABASE_URL` | Default SQLite under `backend/data/`. Prod: `postgresql+psycopg://…` |
| `INFRA_SECRET_KEY` | JWT signing. Empty → auto-created file (backup it). |
| `INFRA_ENCRYPTION_KEY` | Encrypts stored agent secrets. Losing it forces re-enrollment. |
| `INFRA_REQUIRE_HTTPS_FOR_AGENTS` | **`true` in production** |
| `INFRA_NVD_API_KEY` | Faster NVD sync ([request key](https://nvd.nist.gov/developers/request-an-api-key)) |
| `INFRA_CA_BUNDLE` | Corporate root CA PEM if TLS inspection is used |
| `INFRA_CORS_ORIGINS` | Only needed for Vite dev server |

PostgreSQL (optional compose — **not** verified on every workstation):

```bash
export POSTGRES_PASSWORD='use-a-strong-secret'
docker compose up -d
# then set INFRA_DATABASE_URL in backend/.env
```

---

## 4. Production checklist

- [ ] Change initial admin password; delete `initial_admin_password.txt`
- [ ] Terminate TLS in front of the API; set `INFRA_REQUIRE_HTTPS_FOR_AGENTS=true`
- [ ] Use PostgreSQL + backups; do not expose DB ports publicly
- [ ] Backup / inject `INFRA_SECRET_KEY` and `INFRA_ENCRYPTION_KEY`
- [ ] Set `INFRA_NVD_API_KEY`
- [ ] Remove sample data (Settings → Sample data) before go-live
- [ ] Restrict who can issue enrollment tokens (admin)
- [ ] Publish only this repo — never your `backend/data/` or `.env`

---

## 5. Agent installation (clients)

> **Ports:** the agent does **not** listen on the client.  
> You only specify the **central server host + port** (e.g. `8443`).  
> Client firewall: allow **outbound** to that host/port.  
> Server firewall: allow **inbound** HTTPS.

### 5.1 Issue an enrollment token

Web UI → **Agent Management → Enrollment tokens → Issue token**  
The plaintext token (`iit_…`) is shown **once**.

### 5.2 Windows — one command (recommended)

**With Python (from a clone or release zip):**

```powershell
# Admin PowerShell recommended
cd agent\install
.\install.ps1 -Server inventory.example.com -Port 8443 -Token 'iit_...'
```

**Without Python on the target (EXE):**

1. On a build machine (or use the GitHub Actions workflow `release-agent`):

```powershell
conda activate infra_inventory
.\agent\install\build_windows_exe.ps1
# produces agent\dist\InfraAgent.exe
```

2. Copy `InfraAgent.exe` + `install.ps1` to the server, then run the same `install.ps1` command.

This registers a Windows **startup task** named `InfraAgent` (runs as `SYSTEM`).

Lab HTTP example:

```powershell
.\install.ps1 -Server 10.0.0.10 -Port 8000 -Token 'iit_...' -Http
```

### 5.3 Linux — one command

```bash
sudo ./agent/install/install.sh --server inventory.example.com --port 8443 --token 'iit_...'
```

Installs dependencies if needed, enrolls, and enables `infra-agent.systemd` unit `infra-agent.service`.

### 5.4 Python CLI (any OS)

```bash
export INFRA_AGENT_TOKEN='iit_...'
python3 -m infra_agent install --server inventory.example.com --port 8443
unset INFRA_AGENT_TOKEN
```

Useful commands:

```bash
python3 -m infra_agent status
python3 -m infra_agent run-once
python3 -m infra_agent service status|start|stop|uninstall
python3 -m infra_agent collect -o out.json   # collect only — review before sending
```

Config file locations:

| OS | Path |
|---|---|
| Windows | `%ProgramData%\InfraAgent\agent.json` |
| Linux (root) | `/etc/infra-agent/agent.json` |
| Linux (user) | `~/.config/infra-agent/agent.json` |

Private CA: `--ca-file ca.pem` or `install.ps1 -CaFile`. Certificate verification **cannot** be turned off.

---

## 6. Vulnerability feeds

In the UI: **Vulnerability → Feed sync / product mapping**

- Sync NVD / CISA KEV / KISA / EOL, or upload offline JSON/CSV.
- Matching marks uncertain cases as **needs review** (e.g. distro backports, unbounded CPE when policy says so).

---

## 7. Sample data

Settings → Sample data loads labeled fictitious On-Prem + VPC servers (`data_source=sample`).  
Always delete before production. Dashboards/reports can exclude sample rows.

---

## 8. Tests

```bash
conda activate infra_inventory
cd backend && python -m pytest tests -q
cd ../agent && python -m pytest tests -q
cd ../frontend && npm run build
```

CI runs on every PR (`.github/workflows/ci.yml`), including a guard that fails if secret paths are tracked.

---

## 9. Publishing this project to public GitHub

1. Create an empty **public** repository (do not upload `backend/data` or `.env`).
2. On your machine:

```bash
cd infra_inventory
git init
git add .
git status   # confirm .env / data / agent.json are NOT listed
git commit -m "Initial public release of Infra Inventory"
git branch -M main
git remote add origin https://github.com/<YOUR_ORG>/infra-inventory.git
git push -u origin main
```

3. Optional: create a GitHub Release → the `release-agent` workflow builds `InfraAgent.exe`.
4. Replace `<YOUR_ORG>` in docs / clone URLs with your org or username.

---

## Verification honesty

| Area | Status |
|---|---|
| Backend API, ingest, topology, matching, reports | Automated tests + local run |
| Windows agent on Windows 11 (non-admin) | Live enroll/collect verified in development |
| Linux agent / Windows Server SKUs | Code + unit tests; **not** fully verified on every SKU |
| Middleware/DB plugins beyond what was installed locally | Fake-tree unit tests + partial live detection |
| NVD / KEV / KISA / EOL | Live sync verified |
| PostgreSQL / Docker Compose | Supported in code; **run your own validation** |
| Production TLS termination | Implemented; validate in your environment |

---

## License

[MIT](LICENSE)
