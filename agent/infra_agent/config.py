"""Agent configuration file (server URL, agent id, shared secret).

The secret is issued by the server at enrollment and only ever stored in this
file, readable by the account running the agent.
"""
from __future__ import annotations

import json
import os
import tempfile

from .util import IS_WINDOWS, run


def default_path() -> str:
    env = os.environ.get("INFRA_AGENT_CONFIG")
    if env:
        return env
    if IS_WINDOWS:
        return os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "InfraAgent", "agent.json")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return "/etc/infra-agent/agent.json"
    return os.path.join(os.path.expanduser("~"), ".config", "infra-agent", "agent.json")


def load(path: str | None = None) -> dict:
    path = path or default_path()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        raise SystemExit(f"설정 파일이 없습니다: {path}\n먼저 'enroll' 명령으로 Agent를 등록하세요.") from None
    except (OSError, ValueError) as exc:
        raise SystemExit(f"설정 파일을 읽을 수 없습니다: {path} ({exc})") from None
    for key in ("server_url", "agent_id", "secret"):
        if not data.get(key):
            raise SystemExit(f"설정 파일에 '{key}' 값이 없습니다: {path}")
    data["_path"] = path
    return data


def _restrict_windows(path: str) -> str | None:
    """Removes inherited ACLs and grants access to the current user, Administrators and SYSTEM only."""
    user = os.environ.get("USERNAME")
    domain = os.environ.get("USERDOMAIN")
    if not user:
        return "현재 사용자 확인 실패"
    account = f"{domain}\\{user}" if domain else user
    icacls = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icacls.exe")
    out = run([icacls, path, "/inheritance:r", "/grant:r", f"{account}:F", "*S-1-5-32-544:F", "*S-1-5-18:F"], timeout=20)
    if out is None or "1" not in (out.splitlines()[-1] if out.strip() else ""):
        return "icacls 실행 실패"
    return None


def save(data: dict, path: str | None = None) -> tuple[str, str | None]:
    """Writes the config atomically with owner-only permissions. Returns (path, warning)."""
    path = path or default_path()
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    body = json.dumps({k: v for k, v in data.items() if not k.startswith("_")}, indent=2, ensure_ascii=False)
    fd, tmp = tempfile.mkstemp(prefix=".agent-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
        if not IS_WINDOWS:
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    warning = None
    if IS_WINDOWS:
        err = _restrict_windows(path)
        if err:
            warning = f"설정 파일 권한을 제한하지 못했습니다({err}). 파일 ACL을 직접 확인하세요: {path}"
    return path, warning
