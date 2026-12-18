"""HTTPS client for the central server (standard library only).

* TLS certificates are always verified (system trust store or ``ca_file``).
* Plain HTTP is refused unless ``allow_http`` was set explicitly (lab use).
* Every request after enrollment is signed:
  HMAC-SHA256(secret, METHOD \\n PATH \\n TIMESTAMP \\n NONCE \\n SHA256(body))
  so the server can authenticate the agent and verify payload integrity.
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

API_PREFIX = "/api/agent/v1"


class TransportError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def sign(secret: str, method: str, path: str, ts: str, nonce: str, body: bytes) -> str:
    msg = "\n".join([method.upper(), path, ts, nonce, hashlib.sha256(body).hexdigest()]).encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are not followed: a signed request must only go to the configured server."""

    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    def __init__(self, server_url: str, agent_id: str | None = None, secret: str | None = None,
                 ca_file: str | None = None, allow_http: bool = False, timeout: float = 60):
        url = urllib.parse.urlsplit(server_url.rstrip("/"))
        if url.scheme not in ("https", "http") or not url.hostname:
            raise TransportError(f"서버 주소 형식이 올바르지 않습니다: {server_url}")
        if url.scheme == "http" and not allow_http:
            raise TransportError(
                "HTTPS가 아닌 서버 주소는 거부됩니다. 시험 환경에서만 --allow-insecure-http 옵션으로 허용할 수 있습니다."
            )
        self.base = f"{url.scheme}://{url.netloc}{url.path.rstrip('/')}"
        self.base_path = url.path.rstrip("/")
        self.host = url.hostname
        self.agent_id, self.secret, self.timeout = agent_id, secret, timeout
        handlers: list = [_NoRedirect()]
        if url.scheme == "https":
            ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        # no proxy from the environment: inventory must go straight to the configured server
        handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def request(self, method: str, endpoint: str, payload: dict | None = None, signed: bool = True,
                compress: bool = False) -> dict:
        path = f"{self.base_path}{API_PREFIX}{endpoint}"
        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {"User-Agent": f"infra-agent/{__version__}", "Accept": "application/json"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if compress and len(body) > 1024:
            body = gzip.compress(body, 6)
            headers["Content-Encoding"] = "gzip"
        if signed:
            if not (self.agent_id and self.secret):
                raise TransportError("Agent가 등록되지 않았습니다.")
            ts, nonce = str(int(time.time())), secrets.token_hex(16)
            headers.update({
                "X-Agent-Id": self.agent_id, "X-Agent-Timestamp": ts, "X-Agent-Nonce": nonce,
                "X-Agent-Signature": sign(self.secret, method, path, ts, nonce, body),
            })
        req = urllib.request.Request(f"{self.base}{API_PREFIX}{endpoint}", data=body if method != "GET" else None,
                                     method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                data = resp.read(4 * 1024 * 1024)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = str(json.loads(exc.read(65536).decode("utf-8", "replace")).get("detail", ""))
            except (ValueError, OSError, AttributeError):
                pass
            raise TransportError(f"서버 응답 {exc.code}: {detail or exc.reason}", exc.code) from None
        except ssl.SSLError as exc:
            raise TransportError(f"TLS 검증 실패: {exc}") from None
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, ssl.SSLError):
                raise TransportError(f"TLS 검증 실패: {reason}") from None
            raise TransportError(f"서버 연결 실패: {reason}") from None
        try:
            return json.loads(data.decode("utf-8")) if data else {}
        except ValueError:
            raise TransportError("서버 응답을 해석할 수 없습니다.") from None

    # ---- API ---------------------------------------------------------------------
    def enroll(self, token: str, hostname: str, os_family: str) -> dict:
        return self.request("POST", "/enroll", {
            "enrollment_token": token, "hostname": hostname, "os_family": os_family, "agent_version": __version__,
        }, signed=False)

    def heartbeat(self, heartbeat_sec: int | None = None, last_error: str | None = None) -> dict:
        return self.request("POST", "/heartbeat", {
            "agent_version": __version__, "heartbeat_sec": heartbeat_sec, "last_error": (last_error or "")[:1000],
        })

    def send_inventory(self, payload: dict) -> dict:
        return self.request("POST", "/inventory", payload, compress=True)

    def config(self) -> dict:
        return self.request("GET", "/config")
