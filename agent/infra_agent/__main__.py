"""Command line of the inventory agent.

  python -m infra_agent enroll --server https://inventory.example.com:8443
  python -m infra_agent install --server inventory.example.com --port 8443 --token-file token.txt
  python -m infra_agent run-once
  python -m infra_agent daemon
  python -m infra_agent service status|start|stop|uninstall
  python -m infra_agent collect -o out.json
  python -m infra_agent status
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys

from . import __version__, config
from .runner import client_from, collect, daemon, run_once
from .service_mgmt import (
    install_service,
    resolve_server_url,
    start_service,
    status_service,
    stop_service,
    uninstall_service,
)
from .transport import Client, TransportError
from .util import IS_WINDOWS


def _token(args) -> str:
    if args.token_file:
        try:
            with open(args.token_file, "r", encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError as exc:
            raise SystemExit(f"토큰 파일을 읽을 수 없습니다: {exc}") from None
    token = args.token or os.environ.get("INFRA_AGENT_TOKEN")
    if not token:
        raise SystemExit("등록 토큰이 필요합니다: --token-file, INFRA_AGENT_TOKEN 환경변수 또는 --token")
    return token.strip()


def _server_url(args) -> str:
    port = getattr(args, "port", None)
    http = bool(getattr(args, "http", False) or getattr(args, "allow_insecure_http", False))
    # allow_insecure_http alone should not force http scheme when user passed https://
    if getattr(args, "http", False):
        return resolve_server_url(args.server, port, http=True)
    return resolve_server_url(args.server, port, http=False)


def cmd_enroll(args) -> int:
    path = args.config or config.default_path()
    if os.path.exists(path) and not args.force:
        raise SystemExit(f"이미 등록된 설정이 있습니다: {path}\n다시 등록하려면 --force 를 사용하세요.")
    server = _server_url(args)
    client = Client(server, ca_file=args.ca_file, allow_http=args.allow_insecure_http or args.http)
    result = client.enroll(_token(args), socket.gethostname(), "windows" if IS_WINDOWS else "linux")
    data = {"server_url": server.rstrip("/"), "agent_id": result["agent_id"], "secret": result["secret"]}
    if args.ca_file:
        data["ca_file"] = os.path.abspath(args.ca_file)
    if args.allow_insecure_http or args.http:
        data["allow_http"] = True
    saved, warning = config.save(data, path)
    print(f"등록 완료: agent_id={result['agent_id']}")
    print(f"서버 URL  : {data['server_url']}")
    print(f"설정 파일: {saved}")
    if warning:
        print(f"경고: {warning}", file=sys.stderr)
    if data.get("allow_http"):
        print("경고: 평문 HTTP 사용 중입니다. 운영 환경에서는 반드시 HTTPS(TLS)를 사용하세요.", file=sys.stderr)
    return 0


def cmd_install(args) -> int:
    """Enroll (if needed) and register as an OS startup service/task."""
    path = args.config or config.default_path()
    if not os.path.exists(path) or args.force:
        # Reuse enroll logic.
        class _A:  # noqa: N801 - tiny adapter for cmd_enroll
            pass

        a = _A()
        for k, v in vars(args).items():
            setattr(a, k, v)
        a.config = path
        cmd_enroll(a)
    elif not args.force:
        print(f"기존 설정 사용: {path}")
    if args.no_service:
        print("서비스 등록을 건너뛰었습니다 (--no-service). 수동 실행: infra_agent daemon")
        return 0
    print(install_service(path))
    return 0


def cmd_run_once(args) -> int:
    result = run_once(config.load(args.config))
    errors = result.pop("_errors", [])
    print(json.dumps({k: v for k, v in result.items() if not k.startswith("_")}, ensure_ascii=False, indent=2))
    for e in errors:
        print(f"수집 경고 [{e['section']}]: {e['message']}", file=sys.stderr)
    return 0


def cmd_daemon(args) -> int:
    try:
        daemon(config.load(args.config))
    except KeyboardInterrupt:
        pass
    return 0


def cmd_collect(args) -> int:
    payload = collect()
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        summary = {k: (len(v) if isinstance(v, list) else None) for k, v in payload.items()
                   if k in ("processes", "services", "packages", "software", "middleware", "databases", "errors")}
        print(f"저장: {args.output}  {summary}  ({payload['duration_ms']} ms)")
    else:
        sys.stdout.write(text + "\n")
    return 0


def cmd_status(args) -> int:
    cfg = config.load(args.config)
    print(f"agent version : {__version__}")
    print(f"config        : {cfg['_path']}")
    print(f"server        : {cfg['server_url']}")
    print(f"agent id      : {cfg['agent_id']}")
    conf = client_from(cfg).config()
    print(f"server check  : OK (collect interval {conf.get('collect_interval_sec')}s, server time {conf.get('server_time')})")
    return 0


def cmd_service(args) -> int:
    action = args.service_action
    if action == "install":
        cfg = config.load(args.config)
        print(install_service(cfg["_path"]))
    elif action == "uninstall":
        print(uninstall_service())
    elif action == "status":
        print(status_service())
    elif action == "start":
        print(start_service())
    elif action == "stop":
        print(stop_service())
    else:
        raise SystemExit(f"알 수 없는 서비스 동작: {action}")
    return 0


def _add_server_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--server", required=True,
                   help="중앙 서버 호스트 또는 URL (예: inventory.example.com 또는 https://inventory.example.com:8443)")
    p.add_argument("--port", type=int, default=0,
                   help="서버 포트. URL에 포트가 없을 때만 적용 (예: 8443 → https://host:8443)")
    p.add_argument("--token", help="등록 토큰 (명령줄 노출 방지를 위해 --token-file 권장)")
    p.add_argument("--token-file", help="등록 토큰이 들어 있는 파일")
    p.add_argument("--ca-file", help="사설 CA 인증서(PEM) 경로")
    p.add_argument("--http", action="store_true", help="http:// 사용 (시험 환경 전용, HTTPS 권장)")
    p.add_argument("--allow-insecure-http", action="store_true",
                   help="평문 HTTP 허용 (시험 환경 전용). --http 와 동일하게 취급됩니다.")
    p.add_argument("--force", action="store_true", help="기존 설정 덮어쓰기")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(
        prog="infra_agent",
        description="통합 인프라 자산관리 수집 Agent (읽기 전용). 인바운드 포트 없음 — 서버로만 아웃바운드 연결.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    def common_args(p):
        p.add_argument("--config", help="설정 파일 경로 (기본: OS별 표준 위치 또는 INFRA_AGENT_CONFIG)")

    p = sub.add_parser("enroll", help="중앙 서버에 Agent 등록")
    _add_server_args(p)
    common_args(p)
    p.set_defaults(fn=cmd_enroll)

    p = sub.add_parser("install", help="등록 + OS 서비스/시작 작업 등록 (권장)")
    _add_server_args(p)
    p.add_argument("--no-service", action="store_true", help="등록만 하고 서비스는 만들지 않음")
    common_args(p)
    p.set_defaults(fn=cmd_install)

    for name, fn, text in (("run-once", cmd_run_once, "1회 수집 후 전송"), ("daemon", cmd_daemon, "주기 수집(상주)"),
                           ("status", cmd_status, "등록 상태 및 서버 연결 확인")):
        p = sub.add_parser(name, help=text)
        common_args(p)
        p.set_defaults(fn=fn)

    p = sub.add_parser("collect", help="수집만 수행하고 전송하지 않음 (전송 내용 사전 검토용)")
    p.add_argument("-o", "--output", help="결과 JSON 저장 경로")
    p.set_defaults(fn=cmd_collect)

    p = sub.add_parser("service", help="서비스/시작 작업 관리")
    p.add_argument("service_action", choices=["install", "uninstall", "status", "start", "stop"])
    common_args(p)
    p.set_defaults(fn=cmd_service)

    args = parser.parse_args(argv)
    try:
        return args.fn(args)
    except TransportError as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or exc.stdout or str(exc)).strip()
        print(f"오류: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
