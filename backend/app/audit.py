"""Audit trail: every change request and every sensitive data access is recorded."""
from __future__ import annotations

import logging
import re

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from .database import SessionLocal
from .models import AuditLog
from .security import decode_access_token

log = logging.getLogger("infra.audit")

# GET requests that count as "data access" and are logged.
_DATA_ACCESS = [
    (re.compile(r"^/api/v1/servers/\d+"), "server_detail"),
    (re.compile(r"^/api/v1/tables/[^/]+/export"), "export"),
    (re.compile(r"^/api/v1/reports/[^/]+/download"), "report_download"),
    (re.compile(r"^/api/v1/tables/(accounts|processes|audit_logs|users)\b"), "sensitive_table"),
    (re.compile(r"^/api/v1/snapshots/"), "raw_snapshot"),
    (re.compile(r"^/api/v1/topology"), "topology"),
]
_SKIP = re.compile(r"^/api/v1/auth/login$")  # logged explicitly with outcome


def write_audit(
    *,
    category: str,
    action: str,
    username: str | None = None,
    role: str | None = None,
    method: str | None = None,
    path: str | None = None,
    status_code: int | None = None,
    client_ip: str | None = None,
    detail: dict | None = None,
) -> None:
    try:
        with SessionLocal() as db:
            db.add(
                AuditLog(
                    category=category,
                    action=action,
                    username=username,
                    role=role,
                    method=method,
                    path=(path or "")[:512],
                    status_code=status_code,
                    client_ip=client_ip,
                    detail=detail,
                )
            )
            db.commit()
    except Exception:  # audit must never break the request
        log.exception("failed to write audit log")


class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        path = request.url.path
        if not path.startswith("/api/v1/") or _SKIP.match(path):
            return response

        category = action = None
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            category, action = "change", f"{request.method} {path}"
        elif request.method == "GET":
            for pat, name in _DATA_ACCESS:
                if pat.match(path):
                    category, action = "data_access", name
                    break
        if category is None:
            return response

        username = role = None
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            claims = decode_access_token(auth[7:])
            if claims:
                username, role = claims.get("usr"), claims.get("role")
        query = request.url.query
        write_audit(
            category=category,
            action=action,
            username=username,
            role=role,
            method=request.method,
            path=path + (f"?{query}" if query else ""),
            status_code=response.status_code,
            client_ip=request.client.host if request.client else None,
        )
        return response
