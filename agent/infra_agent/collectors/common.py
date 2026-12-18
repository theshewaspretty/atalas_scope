"""Cross-platform collection through psutil (read-only OS APIs)."""
from __future__ import annotations

import datetime
import ipaddress
import platform
import socket
import time

import psutil

from ..util import mask_secrets

_FAMILY_V4, _FAMILY_V6 = socket.AF_INET, socket.AF_INET6
_LINK = getattr(psutil, "AF_LINK", None)


def _iso(ts: float | None) -> str | None:
    if not ts:
        return None
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_system() -> dict:
    hostname = socket.gethostname()
    try:
        fqdn = socket.getfqdn()
    except OSError:
        fqdn = hostname
    boot = psutil.boot_time()
    return {
        "hostname": hostname,
        "fqdn": fqdn if fqdn and fqdn != "localhost" else hostname,
        "architecture": platform.machine(),
        "boot_time": _iso(boot),
        "uptime_seconds": int(time.time() - boot),
        "timezone": time.tzname[0] if time.tzname else None,
    }


def collect_hardware() -> dict:
    vm = psutil.virtual_memory()
    out = {
        "cpu_physical_cores": psutil.cpu_count(logical=False),
        "cpu_logical_cores": psutil.cpu_count(logical=True),
        "memory_total_mb": int(vm.total / 1024 / 1024),
        "swap_total_mb": int(psutil.swap_memory().total / 1024 / 1024),
    }
    filesystems = []
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in (part.opts or "") or not part.fstype:
            continue
        if part.fstype in ("squashfs", "tmpfs", "devtmpfs", "overlay", "iso9660"):
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        filesystems.append({
            "device": part.device, "mountpoint": part.mountpoint, "fstype": part.fstype,
            "total_gb": round(usage.total / 1024**3, 2), "used_gb": round(usage.used / 1024**3, 2),
            "use_pct": round(usage.percent, 1),
        })
    out["filesystems"] = filesystems
    return out


def _prefix(address: str, netmask: str | None) -> int | None:
    if not netmask:
        return None
    try:
        if ":" in address:
            return ipaddress.IPv6Network(f"::/{netmask}", strict=False).prefixlen if ":" in netmask else int(netmask)
        return ipaddress.IPv4Network(f"0.0.0.0/{netmask}").prefixlen
    except ValueError:
        return None


def primary_ip_towards(server_host: str | None) -> str | None:
    """Local address the OS would use to reach the central server (no packet is sent)."""
    for target in filter(None, [server_host, "192.0.2.1"]):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target, 9))
                ip = s.getsockname()[0]
                if ip and not ip.startswith("127.") and ip != "0.0.0.0":
                    return ip
        except OSError:
            continue
    return None


def collect_interfaces() -> list[dict]:
    stats = psutil.net_if_stats()
    out = []
    for name, addrs in psutil.net_if_addrs().items():
        st = stats.get(name)
        nic = {"name": name, "mac": None, "is_up": st.isup if st else None, "mtu": st.mtu if st else None,
               "speed_mbps": (st.speed or None) if st else None, "addresses": []}
        for a in addrs:
            if _LINK is not None and a.family == _LINK:
                nic["mac"] = a.address
            elif a.family in (_FAMILY_V4, _FAMILY_V6):
                address = a.address.split("%")[0]
                nic["addresses"].append({"address": address, "netmask": a.netmask, "prefix": _prefix(address, a.netmask)})
        out.append(nic)
    return out


def collect_sockets(names_by_pid: dict[int, str]) -> tuple[list[dict], list[dict], str | None]:
    """Listening ports (TCP/UDP) and current connections. Returns (ports, connections, warning)."""
    warning = None
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError, RuntimeError) as exc:
        return [], [], f"소켓 목록 조회 권한 부족: {exc}"
    ports, connections, seen = [], [], set()
    missing_pid = 0
    for c in conns:
        proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        laddr = c.laddr if c.laddr else None
        if not laddr:
            continue
        lip, lport = laddr[0].split("%")[0], laddr[1]
        pname = names_by_pid.get(c.pid) if c.pid else None
        if c.pid is None:
            missing_pid += 1
        if (proto == "tcp" and c.status == psutil.CONN_LISTEN) or (proto == "udp" and not c.raddr):
            key = (proto, lip, lport)
            if key not in seen:
                seen.add(key)
                ports.append({"protocol": proto, "address": lip, "port": lport, "pid": c.pid, "process": pname})
        elif c.raddr:
            connections.append({
                "protocol": proto, "local_address": lip, "local_port": lport,
                "remote_address": c.raddr[0].split("%")[0], "remote_port": c.raddr[1],
                "state": c.status if proto == "tcp" else None, "pid": c.pid, "process": pname,
            })
    if missing_pid and missing_pid > len(conns) // 2:
        warning = "일부 소켓의 소유 프로세스를 확인할 수 없음(권한 부족: root/관리자 권한으로 실행 시 PID 수집)"
    return ports, connections, warning


def collect_processes() -> tuple[list[dict], list[dict]]:
    """Returns (payload rows, internal rows). Internal rows keep the argv list for the detectors."""
    rows, internal = [], []
    attrs = ["pid", "ppid", "name", "username", "exe", "cmdline", "create_time", "memory_info"]
    for p in psutil.process_iter(attrs=attrs, ad_value=None):
        i = p.info
        argv = i.get("cmdline") or []
        mem = i.get("memory_info")
        row = {
            "pid": i["pid"], "ppid": i.get("ppid"), "name": i.get("name"), "username": i.get("username"),
            "exe": i.get("exe") or None,
            "cmdline": mask_secrets(" ".join(argv)[:4000]) if argv else None,
            "started_at": _iso(i.get("create_time")),
            "memory_mb": round(mem.rss / 1024 / 1024, 1) if mem else None,
        }
        rows.append(row)
        internal.append({**row, "argv": argv})
    return rows, internal
