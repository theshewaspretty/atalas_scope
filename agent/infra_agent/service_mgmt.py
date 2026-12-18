"""Install / uninstall the agent as an OS service (or startup task).

Windows: Scheduled Task at startup (no extra dependency; works as SYSTEM).
Linux:   systemd unit under /etc/systemd/system/infra-agent.service.

The agent never opens an inbound port. It only makes outbound HTTPS calls to
the inventory server URL you configure (host + optional port).
"""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap

from .util import IS_WINDOWS, which

SERVICE_NAME = "InfraAgent"
TASK_NAME = "InfraAgent"
UNIT_NAME = "infra-agent.service"


def _exe_and_args(config_path: str) -> tuple[str, list[str]]:
    """Return (program, args) for running the daemon with this config."""
    if getattr(sys, "frozen", False):
        return sys.executable, ["daemon", "--config", config_path]
    return sys.executable, ["-m", "infra_agent", "daemon", "--config", config_path]


def _run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, capture_output=True, text=True, encoding="utf-8", errors="replace")


def _windows_install(config_path: str) -> str:
    program, args = _exe_and_args(config_path)
    # Quote for schtasks /TR (single string).
    tr = " ".join([f'"{program}"'] + [f'"{a}"' if " " in a else a for a in args])
    # Remove previous task if any, then create ONSTART + run now.
    _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], check=False)
    _run([
        "schtasks", "/Create", "/TN", TASK_NAME,
        "/TR", tr,
        "/SC", "ONSTART",
        "/RU", "SYSTEM",
        "/RL", "HIGHEST",
        "/F",
    ])
    _run(["schtasks", "/Run", "/TN", TASK_NAME], check=False)
    return (
        f"Windows 시작 작업 '{TASK_NAME}'을 등록했습니다 (SYSTEM).\n"
        f"  확인: schtasks /Query /TN {TASK_NAME} /V /FO LIST\n"
        f"  중지: schtasks /End /TN {TASK_NAME}\n"
        f"  제거: python -m infra_agent service uninstall"
    )


def _windows_uninstall() -> str:
    _run(["schtasks", "/End", "/TN", TASK_NAME], check=False)
    r = _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], check=False)
    if r.returncode != 0:
        return f"작업 '{TASK_NAME}'을 찾지 못했거나 제거에 실패했습니다."
    return f"Windows 시작 작업 '{TASK_NAME}'을 제거했습니다."


def _windows_status() -> str:
    r = _run(["schtasks", "/Query", "/TN", TASK_NAME, "/FO", "LIST"], check=False)
    if r.returncode != 0:
        return f"작업 '{TASK_NAME}'이 없습니다."
    return (r.stdout or r.stderr or "").strip()


def _linux_unit(config_path: str) -> str:
    program, args = _exe_and_args(config_path)
    # Prefer absolute python for systemd.
    if not getattr(sys, "frozen", False):
        program = os.path.realpath(program)
    exec_start = " ".join([program] + args)
    # WorkingDirectory: agent package parent when not frozen.
    if getattr(sys, "frozen", False):
        workdir = os.path.dirname(program)
    else:
        workdir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return textwrap.dedent(f"""\
        [Unit]
        Description=Infra Inventory Agent (read-only collection)
        After=network-online.target
        Wants=network-online.target

        [Service]
        Type=simple
        ExecStart={exec_start}
        WorkingDirectory={workdir}
        Restart=on-failure
        RestartSec=30
        # Read-only collection; no inbound ports.
        NoNewPrivileges=true
        ProtectSystem=full
        ProtectHome=read-only
        PrivateTmp=true

        [Install]
        WantedBy=multi-user.target
        """)


def _linux_install(config_path: str) -> str:
    if which("systemctl") is None:
        raise SystemExit("systemctl 이 없습니다. systemd 환경에서 실행하거나 --no-service 로 설치하세요.")
    unit_path = f"/etc/systemd/system/{UNIT_NAME}"
    body = _linux_unit(config_path)
    with open(unit_path, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(unit_path, 0o644)
    _run(["systemctl", "daemon-reload"])
    _run(["systemctl", "enable", "--now", UNIT_NAME])
    return (
        f"systemd 유닛 '{UNIT_NAME}'을 등록하고 시작했습니다.\n"
        f"  상태: systemctl status {UNIT_NAME}\n"
        f"  로그: journalctl -u {UNIT_NAME} -f\n"
        f"  제거: python3 -m infra_agent service uninstall"
    )


def _linux_uninstall() -> str:
    if which("systemctl") is None:
        return "systemctl 이 없습니다."
    _run(["systemctl", "disable", "--now", UNIT_NAME], check=False)
    unit_path = f"/etc/systemd/system/{UNIT_NAME}"
    if os.path.exists(unit_path):
        os.unlink(unit_path)
        _run(["systemctl", "daemon-reload"], check=False)
        return f"systemd 유닛 '{UNIT_NAME}'을 제거했습니다."
    return f"유닛 파일이 없습니다: {unit_path}"


def _linux_status() -> str:
    if which("systemctl") is None:
        return "systemctl 이 없습니다."
    r = _run(["systemctl", "status", UNIT_NAME, "--no-pager"], check=False)
    return (r.stdout or r.stderr or "").strip()


def install_service(config_path: str) -> str:
    if IS_WINDOWS:
        return _windows_install(config_path)
    return _linux_install(config_path)


def uninstall_service() -> str:
    if IS_WINDOWS:
        return _windows_uninstall()
    return _linux_uninstall()


def status_service() -> str:
    if IS_WINDOWS:
        return _windows_status()
    return _linux_status()


def start_service() -> str:
    if IS_WINDOWS:
        _run(["schtasks", "/Run", "/TN", TASK_NAME])
        return f"작업 '{TASK_NAME}' 실행을 요청했습니다."
    _run(["systemctl", "start", UNIT_NAME])
    return f"유닛 '{UNIT_NAME}'을 시작했습니다."


def stop_service() -> str:
    if IS_WINDOWS:
        _run(["schtasks", "/End", "/TN", TASK_NAME], check=False)
        return f"작업 '{TASK_NAME}' 중지를 요청했습니다."
    _run(["systemctl", "stop", UNIT_NAME])
    return f"유닛 '{UNIT_NAME}'을 중지했습니다."


def resolve_server_url(server: str, port: int | None = None, http: bool = False) -> str:
    """Build a full server URL from host/URL + optional port.

    Examples:
      inventory.example.com + port 8443 -> https://inventory.example.com:8443
      https://inventory.example.com/api  -> unchanged (port ignored if URL already has scheme+port)
    """
    s = (server or "").strip().rstrip("/")
    if not s:
        raise SystemExit("--server 가 필요합니다.")
    if "://" not in s:
        scheme = "http" if http else "https"
        s = f"{scheme}://{s}"
    if http and s.startswith("https://"):
        raise SystemExit("--http 와 https:// URL을 함께 쓸 수 없습니다. http:// 주소를 쓰거나 --http 를 빼세요.")
    if port and port > 0:
        # Insert/replace port only when the netloc has no explicit port yet.
        from urllib.parse import urlparse, urlunparse

        u = urlparse(s)
        host = u.hostname or ""
        if not host:
            raise SystemExit(f"서버 주소를 해석할 수 없습니다: {server}")
        if u.port is None:
            netloc = f"{host}:{int(port)}"
            if u.username:
                auth = u.username + (f":{u.password}" if u.password else "")
                netloc = f"{auth}@{netloc}"
            s = urlunparse((u.scheme, netloc, u.path, u.params, u.query, u.fragment)).rstrip("/")
    return s
