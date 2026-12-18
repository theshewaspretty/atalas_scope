"""Detector base class and the read-only context handed to every detector."""
from __future__ import annotations

import os
import re

import psutil

from .. import util


class Context:
    """Snapshot of the host (processes, ports, services, packages) plus read-only helpers."""

    def __init__(self, os_family: str, processes: list[dict], ports: list[dict], services: list[dict],
                 packages: list[dict], software: list[dict]):
        self.os_family = os_family
        self.is_windows = os_family == "windows"
        self.processes = processes  # dicts with pid, ppid, name, username, exe, argv
        self.services = services
        self.packages = {str(p.get("name", "")).lower(): p for p in packages}
        self.software = software
        self._ports_by_pid: dict[int, set[int]] = {}
        for p in ports:
            if p.get("pid") and p.get("protocol") == "tcp":
                self._ports_by_pid.setdefault(p["pid"], set()).add(p["port"])
        self._children: dict[int, list[int]] = {}
        for proc in processes:
            if proc.get("ppid") is not None:
                self._children.setdefault(proc["ppid"], []).append(proc["pid"])
        self._by_pid = {p["pid"]: p for p in processes}

    # ---- processes ------------------------------------------------------------
    def find(self, names: tuple[str, ...] = (), cmd_contains: tuple[str, ...] = (), name_regex: str | None = None) -> list[dict]:
        """Processes whose executable name matches or whose command line contains a marker."""
        wanted = {n.lower() for n in names}
        rx = re.compile(name_regex, re.I) if name_regex else None
        out = []
        for p in self.processes:
            name = (p.get("name") or "").lower()
            base = name[:-4] if name.endswith(".exe") else name
            argv = p.get("argv") or []
            hit = (name in wanted or base in wanted) if wanted else False
            if not hit and rx and rx.search(name):
                hit = True
            if not hit and cmd_contains:
                joined = " ".join(argv)
                hit = any(marker in joined for marker in cmd_contains)
            if hit:
                out.append(p)
        return out

    def roots(self, procs: list[dict]) -> list[dict]:
        """Drops worker processes whose parent is in the same list (keeps master processes)."""
        pids = {p["pid"] for p in procs}
        return [p for p in procs if p.get("ppid") not in pids]

    def ports_of(self, pid: int | None, with_children: bool = True) -> list[int]:
        if not pid:
            return []
        ports = set(self._ports_by_pid.get(pid, set()))
        if with_children:
            stack, seen = list(self._children.get(pid, [])), set()
            while stack:
                child = stack.pop()
                if child in seen:
                    continue
                seen.add(child)
                ports |= self._ports_by_pid.get(child, set())
                stack.extend(self._children.get(child, []))
        return sorted(ports)

    def env_of(self, pid: int | None, *keys: str) -> dict:
        """Selected environment variables of a process. Only the named keys are read;
        the environment itself is never transmitted."""
        if not pid:
            return {}
        try:
            env = psutil.Process(pid).environ()
        except (psutil.Error, OSError):
            return {}
        return {k: env[k] for k in keys if env.get(k)}

    def cwd_of(self, pid: int | None) -> str | None:
        try:
            return psutil.Process(pid).cwd() if pid else None
        except (psutil.Error, OSError):
            return None

    # ---- services / packages -----------------------------------------------------
    def service(self, *names: str, contains: str | None = None) -> dict | None:
        wanted = {n.lower() for n in names}
        for s in self.services:
            name = str(s.get("name") or "").lower()
            if name in wanted or name.replace(".service", "") in wanted:
                return s
            if contains and contains.lower() in name:
                return s
        return None

    def package(self, *names: str) -> dict | None:
        for n in names:
            p = self.packages.get(n.lower())
            if p:
                return p
        return None

    def install_source(self, exe: str | None, *package_names: str) -> str:
        """os_package when the binary comes from the distribution package manager."""
        if self.is_windows:
            return "binary"
        if self.package(*package_names) and exe and exe.startswith(("/usr/", "/bin/", "/sbin/")) and not exe.startswith("/usr/local/"):
            return "os_package"
        return "binary" if exe else "unknown"

    # ---- helpers re-exported for detectors --------------------------------------------
    run = staticmethod(util.run)
    read = staticmethod(util.read_text)

    @staticmethod
    def exists(path: str | None) -> bool:
        return bool(path) and os.path.exists(path)


class Detector:
    """Base class of a detection plugin.

    ``detect`` returns a list of instance dicts using the payload field names
    (product, version, install_path, ports, config_path, ...). Detection must be
    read-only and must never return credential values.
    """

    kind = "middleware"  # middleware | database
    name = "detector"

    def detect(self, ctx: Context) -> list[dict]:  # pragma: no cover - interface
        raise NotImplementedError

    @staticmethod
    def base(product: str, display_name: str, vendor: str, proc: dict | None = None, **extra) -> dict:
        item = {
            "product": product, "display_name": display_name, "vendor": vendor,
            "status": "running" if proc else "installed",
            "pid": proc.get("pid") if proc else None,
            "run_user": proc.get("username") if proc else None,
            "exe_path": proc.get("exe") if proc else None,
            "detection_methods": ["process"] if proc else [],
        }
        item.update(extra)
        return item

    @staticmethod
    def method(item: dict, name: str) -> None:
        if name not in item["detection_methods"]:
            item["detection_methods"].append(name)
