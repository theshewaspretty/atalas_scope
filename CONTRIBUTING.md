# Contributing

## Languages

- Primary README: English (`README.md`)
- Localized guides: [`docs/README.ko.md`](docs/README.ko.md), [`docs/README.zh.md`](docs/README.zh.md)

## Development setup

```bash
conda env create -f environment.yml
conda activate infra_inventory
cd frontend && npm install && npm run build && cd ..
cp backend/.env.example backend/.env   # edit locally; never commit
./scripts/run_backend.ps1              # or scripts/run_backend.sh
```

## Tests

```bash
cd backend && python -m pytest tests -q
cd ../agent && python -m pytest tests -q
cd ../frontend && npm run build
```

## Secrets

Never commit `backend/data/`, `backend/.env`, `*.key`, or `agent.json`.
See [SECURITY.md](SECURITY.md).

## Pull requests

- Keep sample vs real inventory data clearly labeled (`data_source`).
- Do not claim unverified collectors or cloud connectors as production-proven.
- Prefer small, reviewable PRs.
