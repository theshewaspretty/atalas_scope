# Contributing

Thanks for helping improve **Infra Inventory**.

## Languages

| Doc | Language |
|---|---|
| [README.md](README.md) | English (screenshots + Docker first) |
| [docs/README.ko.md](docs/README.ko.md) | 한국어 |
| [docs/README.zh.md](docs/README.zh.md) | 中文 |

## Development setup

**Docker (closest to self-hosted):**

```bash
export POSTGRES_PASSWORD='dev-only'
docker compose up --build
```

**Conda (iterating on code):**

```bash
conda env create -f environment.yml
conda activate infra_inventory
cd frontend && npm install && npm run build && cd ..
cp backend/.env.example backend/.env   # never commit .env
./scripts/run_backend.ps1              # or scripts/run_backend.sh
```

## Tests

```bash
cd backend && python -m pytest tests -q
cd ../agent && python -m pytest tests -q
cd ../frontend && npm run build
```

CI runs the same checks on every PR (`.github/workflows/ci.yml`), including a guard against tracked secrets.

## Secrets

Never commit:

- `backend/data/` (DB, keys, initial admin password)
- `backend/.env`, `agent.json`, `*.key`, enrollment tokens

See [SECURITY.md](SECURITY.md).

## Screenshots / demo media

Product screenshots live in `docs/screenshots/`. If you refresh them:

1. Run the app with sample or real data clearly labeled.
2. Capture Dashboard, Topology, Servers, CVSS, Agents.
3. Regenerate `demo.gif` / `demo.mp4` (see scripts or Pillow/imageio).
4. Do not commit `docs/screenshots/.token`.

## Pull requests

- Keep sample vs real inventory data clearly labeled (`data_source`).
- Do not claim unverified collectors or cloud connectors as production-proven.
- Prefer small, reviewable PRs.
- Update README screenshots when UI chrome changes materially.

## Suggested repository topics

`infrastructure` `inventory` `devops` `self-hosted` `cloud` `asset-management`
