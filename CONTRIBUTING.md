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

See [SECURITY.md](SECURITY.md).

