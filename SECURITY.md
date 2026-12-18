# Security Policy

## What this project never publishes

Do **not** commit or upload:

| Item | Location (local only) |
|---|---|
| Database files | `backend/data/*.db*` |
| JWT signing key | `backend/data/secret.key` or `INFRA_SECRET_KEY` |
| Agent secret encryption key | `backend/data/encryption.key` or `INFRA_ENCRYPTION_KEY` |
| Initial admin password file | `backend/data/initial_admin_password.txt` |
| Backend env file | `backend/.env` |
| Agent credentials | `agent.json`, `%ProgramData%\InfraAgent\agent.json`, `/etc/infra-agent/agent.json` |
| Enrollment tokens | `iit_…` values (shown once in the UI) |
| NVD API keys, cloud keys | environment / secret manager only |
| TLS private keys | `*.pem` / `*.key` (except public CA bundles you intentionally document) |

Copy `backend/.env.example` → `backend/.env` and fill secrets **locally**.
`.gitignore` excludes these paths by default.

## Reporting a vulnerability

Please open a **private** security advisory on GitHub (Security → Advisories),
or email the repository maintainers. Do not file a public issue with exploit details.

## Agent security model

- Collection is **read-only**. No remote shell, no auto-patching, no inbound listen port.
- After enrollment, agents authenticate with per-agent HMAC signatures (not the enrollment token).
- TLS certificate verification cannot be disabled. Lab HTTP requires an explicit `--http` flag.
- Passwords / tokens found in process arguments are masked before upload.
