"""Collection orchestration: builds one inventory payload and (in daemon mode) sends it periodically.

The agent only reads. The server never sends commands: the only values taken
from server responses are the collection interval and the heartbeat interval.
"""
from __future__ import annotations

import datetime
import random
import time
import urllib.parse

from . import SCHEMA_VERSION, __version__
from .collectors import common, os_collector
from .plugins import Context, run_detectors
from .transport import Client, TransportError
from .util import IS_WINDOWS, eprint

MIN_INTERVAL, MAX_INTERVAL = 300, 7 * 86400


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _Sections:
    """Runs each collection step in isolation: a failing step is reported, the rest continues.

    A section that failed is left out of the payload, so the server keeps the
    previously collected state of that section instead of wiping it.
    """

    def __init__(self):
        self.errors: list[dict] = []

    def run(self, section: str, fn, default=None):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - isolation is the point
            self.errors.append({"section": section, "message": f"{type(exc).__name__}: {exc}"[:300]})
            return default

    def warn(self, section: str, message: str | None) -> None:
        if message:
            self.errors.append({"section": section, "message": str(message)[:300]})


def collect(server_url: str | None = None) -> dict:
    """Collects the full inventory of this host and returns the payload (nothing is sent)."""
    started = time.time()
    sec = _Sections()
    osc = os_collector()
    payload: dict = {"schema_version": SCHEMA_VERSION, "agent_version": __version__, "collected_at": _now()}
    if osc is None:
        sec.warn("os", "지원하지 않는 운영체제입니다(공통 항목만 수집).")
    payload["asset_key"] = sec.run("asset_key", osc.asset_key) if osc else None

    ps: dict = {}
    if IS_WINDOWS and osc:
        ps, err = sec.run("powershell", osc.powershell_data, ({}, None))
        sec.warn("powershell", err)

    # ---- system / hardware ---------------------------------------------------
    system = sec.run("system", common.collect_system, {}) or {}
    if osc:
        system.update(sec.run("system.os", (lambda: osc.collect_system(ps)) if IS_WINDOWS else osc.collect_system, {}) or {})
    payload["system"] = system
    hardware = sec.run("hardware", common.collect_hardware, {}) or {}
    if osc:
        extra = sec.run("hardware.os", (lambda: osc.collect_hardware(ps)) if IS_WINDOWS else osc.collect_hardware, {}) or {}
        if IS_WINDOWS and not ps:
            extra.pop("disks", None)  # unknown, not "no disks"
        hardware.update({k: v for k, v in extra.items() if v is not None})
    payload["hardware"] = hardware

    # ---- processes / network ---------------------------------------------------
    processes, internal = sec.run("processes", common.collect_processes, (None, []))
    if processes is not None:
        payload["processes"] = processes
    names = {p["pid"]: p.get("name") for p in internal}
    network: dict = {}
    interfaces = sec.run("network.interfaces", common.collect_interfaces)
    if interfaces is not None:
        network["interfaces"] = interfaces
    host = urllib.parse.urlsplit(server_url).hostname if server_url else None
    network["primary_ip"] = sec.run("network.primary_ip", lambda: common.primary_ip_towards(host))
    ports: list[dict] = []
    sockets = sec.run("network.sockets", lambda: common.collect_sockets(names))
    if sockets is not None:
        ports, connections, warning = sockets
        sec.warn("network.sockets", warning)
        if not (warning and not ports and not connections):
            network["listening_ports"], network["connections"] = ports, connections
    if osc:
        extra = sec.run("network.os", (lambda: osc.collect_network(ps)) if IS_WINDOWS else osc.collect_network, {}) or {}
        network.update(extra)
    payload["network"] = network

    # ---- services / packages / software ------------------------------------------
    services: list[dict] = []
    packages: list[dict] = []
    software: list[dict] = []
    if IS_WINDOWS and osc:
        got = sec.run("services", osc.collect_services)
        if got is not None:
            services = payload["services"] = got
        got = sec.run("software", osc.collect_software)
        if got is not None:
            software = payload["software"] = got
        if ps:
            packages = payload["packages"] = sec.run("hotfixes", lambda: osc.collect_hotfixes(ps), []) or []
    elif osc:
        got = sec.run("services", osc.collect_services)
        if got is not None:
            svc, err = got
            sec.warn("services", err)
            if not err:
                services = payload["services"] = svc
        got = sec.run("packages", osc.collect_packages)
        if got is not None:
            pkgs, err = got
            sec.warn("packages", err)
            if not err:
                packages = payload["packages"] = pkgs

    # ---- accounts / security ------------------------------------------------------
    if osc:
        accounts = sec.run("accounts", (lambda: osc.collect_accounts(ps)) if IS_WINDOWS else osc.collect_accounts)
        if accounts:
            payload["accounts"] = accounts
        security = sec.run("security", osc.collect_security)
        if security:
            payload["security"] = security

    # ---- middleware / database detection plugins ------------------------------------
    if processes is not None:
        ctx = Context(system.get("os_family") or ("windows" if IS_WINDOWS else "linux"), internal, ports, services,
                      packages, software)
        middleware, databases, errors = run_detectors(ctx)
        sec.errors.extend(errors)
        payload["middleware"], payload["databases"] = middleware, databases
        if internal and not any(p.get("argv") for p in internal if p.get("pid", 0) > 4) and not _is_admin():
            sec.warn("privilege", "다른 계정 프로세스의 명령줄을 읽을 수 없음(권한 부족): Java WAS 등 명령줄 기반 탐지가 누락될 수 있음")
        elif not _is_admin():
            sec.warn("privilege", "관리자/root 권한 없이 실행됨: 다른 계정 프로세스의 명령줄·포트 소유 정보가 일부 누락될 수 있음")

    payload["errors"] = sec.errors
    payload["duration_ms"] = int((time.time() - started) * 1000)
    return payload


def _is_admin() -> bool:
    try:
        if IS_WINDOWS:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        import os

        return os.geteuid() == 0
    except Exception:  # noqa: BLE001
        return False


def client_from(cfg: dict) -> Client:
    return Client(cfg["server_url"], cfg["agent_id"], cfg["secret"], cfg.get("ca_file"), bool(cfg.get("allow_http")))


def run_once(cfg: dict) -> dict:
    payload = collect(cfg["server_url"])
    result = client_from(cfg).send_inventory(payload)
    result["_errors"] = payload["errors"]
    result["_duration_ms"] = payload["duration_ms"]
    return result


def _clamp(value, low: int, high: int, default: int) -> int:
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def daemon(cfg: dict) -> None:
    """Heartbeat + periodic collection until interrupted."""
    client = client_from(cfg)
    interval, heartbeat = 3600, 300
    next_collect, last_error = 0.0, None
    eprint(f"[infra-agent {__version__}] started, server={cfg['server_url']}")
    while True:
        now = time.time()
        if now >= next_collect:
            try:
                result = client.send_inventory(collect(cfg["server_url"]))
                interval = _clamp(result.get("collect_interval_sec"), MIN_INTERVAL, MAX_INTERVAL, interval)
                heartbeat = _clamp(result.get("heartbeat_sec"), 30, 3600, heartbeat)
                last_error = None
                eprint(f"[{_now()}] inventory sent: run={result.get('run_id')} status={result.get('status')} "
                       f"changes={result.get('changes')} next in {interval}s")
                next_collect = time.time() + interval + random.uniform(0, min(60, interval * 0.05))
            except TransportError as exc:
                last_error = str(exc)
                eprint(f"[{_now()}] inventory failed: {exc}")
                if exc.status in (401, 403):
                    eprint("인증 실패: Agent가 폐기되었거나 시간이 맞지 않습니다. 재시도 간격을 늘립니다.")
                next_collect = time.time() + min(interval, 900)
            except Exception as exc:  # noqa: BLE001 - the daemon must survive a collection bug
                last_error = f"collect: {type(exc).__name__}: {exc}"
                eprint(f"[{_now()}] collection error: {last_error}")
                next_collect = time.time() + min(interval, 900)
        else:
            try:
                conf = client.heartbeat(heartbeat, last_error)
                new_interval = _clamp(conf.get("collect_interval_sec"), MIN_INTERVAL, MAX_INTERVAL, interval)
                if new_interval != interval:
                    next_collect = min(next_collect, time.time() + new_interval)
                    interval = new_interval
            except TransportError as exc:
                eprint(f"[{_now()}] heartbeat failed: {exc}")
        time.sleep(max(5.0, min(heartbeat, next_collect - time.time())))
