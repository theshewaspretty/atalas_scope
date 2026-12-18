"""Small operator helper for checking a running backend from the command line.

    python scripts/live_check.py token <env_code> <out_file>   # create an enrollment token (written to a file)
    python scripts/live_check.py get /api/v1/dashboard/summary # authenticated GET, prints JSON
    python scripts/live_check.py sync nvd|kev|kisa|eol|match   # start a feed sync and wait for it
    python scripts/live_check.py post /api/v1/admin/sample-data
    python scripts/live_check.py delete /api/v1/admin/sample-data

Admin password: INFRA_ADMIN_PASSWORD, or backend/data/initial_admin_password.txt (first start).
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import httpx

BASE = os.environ.get("INFRA_URL", "http://127.0.0.1:8000")
ROOT = Path(__file__).resolve().parent.parent


def _password() -> str:
    pw = os.environ.get("INFRA_ADMIN_PASSWORD")
    if pw:
        return pw
    f = ROOT / "backend" / "data" / "initial_admin_password.txt"
    if not f.exists():
        raise SystemExit("INFRA_ADMIN_PASSWORD 환경변수를 설정하세요.")
    for line in f.read_text(encoding="utf-8").splitlines():
        if line.lower().startswith("password"):
            return line.split(":", 1)[1].strip()
    return f.read_text(encoding="utf-8").strip().splitlines()[-1].strip()


def client() -> httpx.Client:
    c = httpx.Client(base_url=BASE, timeout=120, trust_env=False)
    r = c.post("/api/v1/auth/login", json={"username": os.environ.get("INFRA_ADMIN_USER", "admin"), "password": _password()})
    if r.status_code != 200:
        raise SystemExit(f"로그인 실패: {r.status_code} {r.text}")
    c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    return c


def show(data) -> None:
    sys.stdout.write(json.dumps(data, ensure_ascii=False, indent=1) + "\n")


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except AttributeError:
        pass
    cmd, args = sys.argv[1], sys.argv[2:]
    c = client()
    if cmd == "token":
        envs = c.get("/api/v1/environments").json()
        envs = envs.get("items", envs) if isinstance(envs, dict) else envs
        env = next((e for e in envs if e["code"] == args[0]), None)
        if env is None:
            raise SystemExit(f"환경 코드 없음: {args[0]} (가능: {[e['code'] for e in envs]})")
        r = c.post("/api/v1/agents/tokens", json={"name": f"cli-{args[0]}-{int(time.time())}", "environment_id": env["id"],
                                                   "expires_in_hours": 1, "max_uses": 1})
        r.raise_for_status()
        Path(args[1]).write_text(r.json()["token"], encoding="utf-8")
        print(f"등록 토큰 생성 (env={env['code']}, 1시간/1회) -> {args[1]}")
    elif cmd == "get":
        r = c.get(args[0])
        print(r.status_code)
        show(r.json())
    elif cmd == "post":
        r = c.post(args[0], json=json.loads(args[1]) if len(args) > 1 else None)
        print(r.status_code)
        show(r.json())
    elif cmd == "delete":
        r = c.delete(args[0])
        print(r.status_code)
        show(r.json())
    elif cmd == "sync":
        r = c.post(f"/api/v1/vulns/sync/{args[0]}")
        print(r.status_code, r.text)
        started = time.time()
        while time.time() - started < float(os.environ.get("SYNC_WAIT", "1500")):
            time.sleep(4)
            try:
                last = (c.get("/api/v1/vulns/sync/status").json()["sources"].get(args[0]) or {}).get("last") or {}
            except httpx.TransportError:
                continue  # idle keep-alive connection closed by the server between polls; just poll again
            if last.get("status") != "running":
                break
        st = c.get("/api/v1/vulns/sync/status").json()
        show({"last": st["sources"].get(args[0], {}).get("last"), "counts": st["counts"]})
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
