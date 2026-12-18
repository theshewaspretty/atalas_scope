"""Crypto helpers: passwords, JWT, secret encryption, agent request signing, masking."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time

import bcrypt
import jwt
from cryptography.fernet import Fernet, InvalidToken

from .config import get_settings

settings = get_settings()
_fernet = Fernet(settings.encryption_key.encode())
JWT_ALG = "HS256"


# ---- passwords ------------------------------------------------------------
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8")[:72], bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8")[:72], hashed.encode())
    except ValueError:
        return False


def password_policy_error(password: str) -> str | None:
    if len(password) < 10:
        return "비밀번호는 10자 이상이어야 합니다."
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w\s]"))
    if classes < 3:
        return "영문 대/소문자, 숫자, 특수문자 중 3종류 이상을 포함해야 합니다."
    return None


# ---- JWT ------------------------------------------------------------------
def create_access_token(user_id: int, username: str, role: str) -> str:
    now = int(time.time())
    payload = {
        "sub": str(user_id),
        "usr": username,
        "role": role,
        "iat": now,
        "exp": now + settings.access_token_minutes * 60,
    }
    return jwt.encode(payload, settings.secret_key, algorithm=JWT_ALG)


def decode_access_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.secret_key, algorithms=[JWT_ALG])
    except jwt.PyJWTError:
        return None


# ---- secrets at rest ------------------------------------------------------
def encrypt(value: str) -> str:
    return _fernet.encrypt(value.encode()).decode()


def decrypt(value: str) -> str | None:
    try:
        return _fernet.decrypt(value.encode()).decode()
    except (InvalidToken, ValueError):
        return None


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_enrollment_token() -> tuple[str, str, str]:
    """Returns (plaintext, sha256 hash, display prefix). Plaintext is shown once."""
    plain = "iit_" + secrets.token_urlsafe(32)
    return plain, sha256_hex(plain.encode()), plain[:10]


def new_agent_secret() -> str:
    return secrets.token_urlsafe(48)


# ---- agent request signing (integrity + authentication) --------------------
def agent_signature(secret: str, method: str, path: str, ts: str, nonce: str, body_sha256: str) -> str:
    msg = "\n".join([method.upper(), path, ts, nonce, body_sha256]).encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()


class NonceCache:
    """In-memory replay guard. Single-process only; use Redis when scaling out."""

    def __init__(self, ttl: int):
        self.ttl = ttl
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def check_and_store(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            if len(self._seen) > 50000:
                self._seen = {k: v for k, v in self._seen.items() if v > now}
            exp = self._seen.get(key)
            if exp and exp > now:
                return False
            self._seen[key] = now + self.ttl
            return True


nonce_cache = NonceCache(ttl=settings.agent_clock_skew_sec * 2)


class FailureLimiter:
    """Blocks a key (user+ip, ip) after too many failures inside a time window."""

    def __init__(self, max_failures: int, window_sec: int):
        self.max_failures, self.window = max_failures, window_sec
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def blocked(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            recent = [t for t in self._fails.get(key, []) if t > now - self.window]
            self._fails[key] = recent
            return len(recent) >= self.max_failures

    def fail(self, key: str) -> None:
        with self._lock:
            if len(self._fails) > 20000:
                self._fails.clear()
            self._fails.setdefault(key, []).append(time.time())

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


login_limiter = FailureLimiter(max_failures=5, window_sec=600)
enroll_limiter = FailureLimiter(max_failures=10, window_sec=600)


# ---- sensitive data masking -------------------------------------------------
_SECRET_WORDS = r"(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|credential|auth)"
_MASK_PATTERNS: list[tuple[re.Pattern, str]] = [
    # key=value / key: value  (also -Dfoo.password=bar, --db-password=bar)
    (
        re.compile(
            r"(?i)([\w.\-]*" + _SECRET_WORDS + r"[\w.\-]*\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s;,&]+)"
        ),
        r"\1****",
    ),
    # --password value
    (re.compile(r"(?i)((?:--?|/)[\w\-]*" + _SECRET_WORDS + r"[\w\-]*\s+)(\S+)"), r"\1****"),
    # scheme://user:pass@host
    (re.compile(r"(://[^/\s:@]+:)([^@\s/]+)(@)"), r"\1****\3"),
]


def mask_secrets(text: str | None) -> str | None:
    if not text:
        return text
    for pat, repl in _MASK_PATTERNS:
        text = pat.sub(repl, text)
    return text
