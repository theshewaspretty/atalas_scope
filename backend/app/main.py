"""Backend API server entry point.

    uvicorn app.main:app --host 0.0.0.0 --port 8000

Serves the REST API (``/api/v1``), the agent collection API (``/api/agent/v1``)
and, when ``frontend/dist`` exists, the built web frontend.
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from starlette.middleware.base import BaseHTTPMiddleware

from . import __version__
from .audit import AuditMiddleware
from .bootstrap import init_db
from .config import get_settings
from .routers import admin, agent_api, auth, inventory, vulns
from .services import scheduler

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
settings = get_settings()


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    if settings.scheduler_enabled:
        scheduler.start()
    yield
    scheduler.stop()


app = FastAPI(
    title="통합 IT 인프라 자산관리 및 취약점 진단 플랫폼",
    version=__version__,
    description="CMDB + ITAM + Vulnerability Management API",
    lifespan=lifespan,
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


app.add_middleware(AuditMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["Content-Disposition"],
)

for module in (auth, agent_api, inventory, vulns, admin):
    app.include_router(module.router)


@app.get("/api/health", tags=["system"])
def health():
    return {"status": "ok", "version": __version__}


# ---- built frontend (single-page app) ------------------------------------------------------
_DIST = Path(settings.frontend_dist)


@app.get("/{full_path:path}", include_in_schema=False)
def spa(full_path: str):
    if full_path.startswith("api/"):
        raise HTTPException(404, "Not Found")
    if not _DIST.is_dir():
        raise HTTPException(404, "프론트엔드가 빌드되지 않았습니다. frontend 에서 `npm run build` 를 실행하거나 개발 서버(5173)를 사용하세요.")
    target = (_DIST / full_path).resolve()
    if full_path and target.is_file() and _DIST.resolve() in target.parents:
        return FileResponse(target)
    return FileResponse(_DIST / "index.html")
