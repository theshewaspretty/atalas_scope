"""Inventory ingestion: normalisation, de-duplication, change detection, history.

The same pipeline is used for real agent payloads and for sample fixtures
(``data_source='sample'``) so both paths exercise identical code.
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import logging
import re
from collections import Counter
from datetime import datetime, timezone

from sqlalchemy import delete, insert, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import (
    Agent,
    AssetChange,
    CollectionRun,
    CollectionSnapshot,
    DatabaseInstance,
    MiddlewareInstance,
    Server,
    ServerAccount,
    ServerConnection,
    ServerDisk,
    ServerFilesystem,
    ServerInterface,
    ServerPackage,
    ServerPort,
    ServerProcess,
    ServerRoute,
    ServerService,
    Subnet,
    utcnow,
)
from ..security import mask_secrets

log = logging.getLogger("infra.ingest")
settings = get_settings()

MAX_CHANGES_PER_RUN = 3000
MAX_ROWS = {"processes": 5000, "packages": 20000, "software": 5000, "connections": 5000, "ports": 5000}


# --------------------------------------------------------------------------
# value coercion
# --------------------------------------------------------------------------
def _s(v, n: int | None = None) -> str | None:
    if v is None:
        return None
    v = str(v).replace("\x00", "").strip()
    if not v:
        return None
    return v[:n] if n else v


def _i(v) -> int | None:
    try:
        return int(v) if v is not None and v != "" else None
    except (TypeError, ValueError):
        return None


def _f(v, nd: int = 2) -> float | None:
    try:
        return round(float(v), nd) if v is not None and v != "" else None
    except (TypeError, ValueError):
        return None


def _b(v) -> bool | None:
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes", "y", "enabled", "on")


def _dt(v) -> datetime | None:
    if v in (None, ""):
        return None
    try:
        if isinstance(v, (int, float)):
            return datetime.fromtimestamp(v, timezone.utc).replace(tzinfo=None)
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        if d.tzinfo:
            d = d.astimezone(timezone.utc).replace(tzinfo=None)
        return d.replace(microsecond=0)
    except (ValueError, OverflowError, OSError):
        return None


def _ip(v) -> str | None:
    if not v:
        return None
    try:
        return str(ipaddress.ip_address(str(v).split("%")[0].strip()))
    except ValueError:
        return None


def _mac(v) -> str | None:
    if not v:
        return None
    hexs = re.sub(r"[^0-9A-Fa-f]", "", str(v))
    if len(hexs) != 12 or set(hexs) == {"0"}:
        return None
    hexs = hexs.upper()
    return ":".join(hexs[i : i + 2] for i in range(0, 12, 2))


def _list(v) -> list:
    return v if isinstance(v, list) else []


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _json_safe(v, depth: int = 0):
    """Bounded, masked copy of free-form config data."""
    if depth > 4:
        return None
    if isinstance(v, dict):
        return {str(k)[:64]: _json_safe(x, depth + 1) for k, x in list(v.items())[:60]}
    if isinstance(v, list):
        return [_json_safe(x, depth + 1) for x in v[:100]]
    if isinstance(v, str):
        return mask_secrets(v[:500])
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    return str(v)[:200]


def is_routable_host_ip(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified)


# --------------------------------------------------------------------------
# change tracking
# --------------------------------------------------------------------------
class ChangeLog:
    def __init__(self, baseline: bool):
        self.baseline = baseline
        self.items: list[dict] = []
        self.total = 0

    def add(self, category: str, change_type: str, item: str, field=None, old=None, new=None) -> None:
        if self.baseline:
            return
        self.total += 1
        if len(self.items) >= MAX_CHANGES_PER_RUN:
            return
        self.items.append(
            {
                "category": category,
                "change_type": change_type,
                "item": (item or "")[:512],
                "field": field,
                "old_value": None if old is None else _short(old),
                "new_value": None if new is None else _short(new),
            }
        )


def _short(v) -> str:
    if isinstance(v, (dict, list)):
        v = json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
    return str(v)[:2000]


def sync_children(
    db: Session,
    server_id: int,
    model,
    new_items: list[dict],
    key_fn,
    label_fn,
    tracked: set[str],
    category: str,
    changes: ChangeLog,
    quiet=None,
) -> int:
    """Upserts a per-server child collection and records added/removed/modified.

    ``quiet(get)`` marks volatile items that are stored but not written to the change history.
    """
    if quiet is None:
        def quiet(_get):
            return False
    rows = db.scalars(select(model).where(model.server_id == server_id)).all()
    existing: dict = {}
    for r in rows:
        k = key_fn(lambda f, r=r: getattr(r, f, None))
        if k in existing:
            db.delete(r)
        else:
            existing[k] = r
    seen: set = set()
    has_last_seen = hasattr(model, "last_seen_at")
    for item in new_items:
        k = key_fn(item.get)
        if k in seen:
            continue  # de-duplicate within one payload
        seen.add(k)
        row = existing.get(k)
        if row is None:
            db.add(model(server_id=server_id, **item))
            if not quiet(item.get):
                changes.add(category, "added", label_fn(item.get))
            continue
        for f, v in item.items():
            old = getattr(row, f)
            if old != v:
                if f in tracked and not quiet(item.get):
                    changes.add(category, "modified", label_fn(item.get), f, old, v)
                setattr(row, f, v)
        if has_last_seen:
            row.last_seen_at = utcnow()
    for k, r in existing.items():
        if k not in seen:
            getter = lambda f, r=r: getattr(r, f, None)  # noqa: E731
            if not quiet(getter):
                changes.add(category, "removed", label_fn(getter))
            db.delete(r)
    return len(seen)


def _volatile_port(get) -> bool:
    """Ports that come and go by themselves: still inventoried, but kept out of the change history.

    UDP sockets are mostly client-side (DNS/mDNS lookups) and share ports between
    processes; TCP ports in the IANA dynamic range (49152+) are RPC-style ports
    reassigned at every restart.
    """
    port = get("port") or 0
    if get("protocol") == "udp":
        return port >= 32768 or port == 5353
    return port >= 49152


def replace_all(db: Session, server_id: int, model, items: list[dict]) -> int:
    """Volatile collections (processes, connections) are replaced without diffing."""
    db.execute(delete(model).where(model.server_id == server_id))
    if items:
        db.execute(insert(model), [{"server_id": server_id, **i} for i in items])
    return len(items)


# --------------------------------------------------------------------------
# section normalisers (agent payload -> model field dicts)
# --------------------------------------------------------------------------
def norm_disks(hw: dict) -> list[dict]:
    out = []
    for d in _list(hw.get("disks")):
        dev = _s(_dict(d).get("device"), 255)
        if not dev:
            continue
        out.append(
            {
                "device": dev,
                "model": _s(d.get("model"), 255),
                "serial": _s(d.get("serial"), 128),
                "media_type": _s(d.get("media_type"), 32),
                "size_gb": _f(d.get("size_gb")),
            }
        )
    return out


def norm_filesystems(hw: dict) -> list[dict]:
    out = []
    for d in _list(hw.get("filesystems")):
        mp = _s(_dict(d).get("mountpoint"), 512)
        if not mp:
            continue
        out.append(
            {
                "mountpoint": mp,
                "device": _s(d.get("device"), 512),
                "fstype": _s(d.get("fstype"), 32),
                "total_gb": _f(d.get("total_gb")),
                "used_gb": _f(d.get("used_gb")),
                "use_pct": _f(d.get("use_pct"), 1),
            }
        )
    return out


def norm_interfaces(net: dict) -> list[dict]:
    out = []
    for nic in _list(net.get("interfaces")):
        nic = _dict(nic)
        name = _s(nic.get("name"), 255)
        if not name:
            continue
        base = {
            "name": name,
            "mac": _mac(nic.get("mac")),
            "is_up": _b(nic.get("is_up")),
            "mtu": _i(nic.get("mtu")),
            "speed_mbps": _i(nic.get("speed_mbps")),
        }
        addrs = [a for a in _list(nic.get("addresses")) if _ip(_dict(a).get("address"))]
        if not addrs:
            out.append({**base, "family": None, "address": None, "prefix": None, "netmask": None, "network_cidr": None})
            continue
        for a in addrs:
            ip = _ip(a.get("address"))
            prefix = _i(a.get("prefix"))
            netmask = _s(a.get("netmask"), 64)
            cidr = None
            try:
                if prefix is None and netmask and ":" not in ip:
                    prefix = ipaddress.ip_network(f"0.0.0.0/{netmask}").prefixlen
                if prefix is not None:
                    cidr = str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
            except ValueError:
                pass
            out.append(
                {
                    **base,
                    "family": "ipv6" if ":" in ip else "ipv4",
                    "address": ip,
                    "prefix": prefix,
                    "netmask": netmask,
                    "network_cidr": cidr,
                }
            )
    return out


def norm_routes(net: dict) -> list[dict]:
    out = []
    for r in _list(net.get("routes")):
        dest = _s(_dict(r).get("destination"), 64)
        if not dest:
            continue
        out.append(
            {
                "destination": dest,
                "gateway": _s(r.get("gateway"), 64),
                "interface": _s(r.get("interface"), 255),
                "metric": _i(r.get("metric")),
            }
        )
    return out


def norm_ports(net: dict) -> list[dict]:
    out = []
    for p in _list(net.get("listening_ports"))[: MAX_ROWS["ports"]]:
        p = _dict(p)
        port = _i(p.get("port"))
        proto = (_s(p.get("protocol"), 8) or "tcp").lower()
        if port is None or not (0 < port < 65536) or proto not in ("tcp", "udp"):
            continue
        out.append(
            {
                "protocol": proto,
                "address": _ip(p.get("address")) or _s(p.get("address"), 64) or "0.0.0.0",
                "port": port,
                "pid": _i(p.get("pid")),
                "process_name": _s(p.get("process"), 255),
            }
        )
    return out


def norm_connections(net: dict) -> list[dict]:
    out, seen = [], set()
    for c in _list(net.get("connections"))[: MAX_ROWS["connections"]]:
        c = _dict(c)
        item = {
            "protocol": (_s(c.get("protocol"), 8) or "tcp").lower(),
            "local_address": _ip(c.get("local_address")),
            "local_port": _i(c.get("local_port")),
            "remote_address": _ip(c.get("remote_address")),
            "remote_port": _i(c.get("remote_port")),
            "state": _s(c.get("state"), 32),
            "pid": _i(c.get("pid")),
            "process_name": _s(c.get("process"), 255),
        }
        if not item["remote_address"]:
            continue
        key = (item["protocol"], item["local_address"], item["local_port"], item["remote_address"], item["remote_port"])
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def norm_processes(items) -> list[dict]:
    out = []
    for p in _list(items)[: MAX_ROWS["processes"]]:
        p = _dict(p)
        pid = _i(p.get("pid"))
        if pid is None:
            continue
        out.append(
            {
                "pid": pid,
                "ppid": _i(p.get("ppid")),
                "name": _s(p.get("name"), 255),
                "username": _s(p.get("username"), 255),
                "exe": _s(p.get("exe")),
                "cmdline": mask_secrets(_s(p.get("cmdline"), 4000)),
                "started_at": _dt(p.get("started_at")),
                "memory_mb": _f(p.get("memory_mb"), 1),
            }
        )
    return out


def norm_services(items) -> list[dict]:
    out = []
    for s in _list(items):
        s = _dict(s)
        name = _s(s.get("name"), 255)
        if not name:
            continue
        out.append(
            {
                "name": name,
                "display_name": _s(s.get("display_name"), 512),
                "status": (_s(s.get("status"), 32) or "unknown").lower(),
                "start_type": (_s(s.get("start_type"), 32) or "").lower() or None,
                "run_as": _s(s.get("run_as"), 255),
                "exe_path": mask_secrets(_s(s.get("exe_path"), 2000)),
            }
        )
    return out


def norm_packages(items, kind: str) -> list[dict]:
    out = []
    limit = MAX_ROWS["packages" if kind == "package" else "software"]
    for p in _list(items)[:limit]:
        p = _dict(p)
        name = _s(p.get("name"), 255)
        if not name:
            continue
        out.append(
            {
                "kind": kind,
                "name": name,
                "version": _s(p.get("version"), 255),
                "arch": _s(p.get("arch"), 32),
                "vendor": _s(p.get("vendor"), 255),
                "source": _s(p.get("source"), 32),
                "install_date": _s(p.get("install_date"), 32),
                "install_location": _s(p.get("install_location"), 1000),
            }
        )
    return out


def norm_accounts(acc: dict) -> list[dict]:
    out = []
    for u in _list(acc.get("users")):
        u = _dict(u)
        name = _s(u.get("name"), 255)
        if not name:
            continue
        out.append(
            {
                "kind": "user",
                "name": name,
                "account_id": _s(u.get("uid") if u.get("uid") is not None else u.get("sid"), 128),
                "primary_group": _s(u.get("gid"), 128),
                "home": _s(u.get("home"), 512),
                "shell": _s(u.get("shell"), 255),
                "is_admin": _b(u.get("is_admin")),
                "disabled": _b(u.get("disabled")),
                "members": None,
                "description": _s(u.get("description"), 1000),
            }
        )
    for g in _list(acc.get("groups")):
        g = _dict(g)
        name = _s(g.get("name"), 255)
        if not name:
            continue
        out.append(
            {
                "kind": "group",
                "name": name,
                "account_id": _s(g.get("gid") if g.get("gid") is not None else g.get("sid"), 128),
                "primary_group": None,
                "home": None,
                "shell": None,
                "is_admin": _b(g.get("is_admin")),
                "disabled": None,
                "members": sorted({str(m)[:255] for m in _list(g.get("members"))})[:500] or None,
                "description": _s(g.get("description"), 1000),
            }
        )
    return out


def _ports(v) -> list[int] | None:
    ports = sorted({p for p in (_i(x) for x in _list(v)) if p and 0 < p < 65536})
    return ports or None


def _refs(v) -> list[dict] | None:
    out = []
    for r in _list(v)[:100]:
        r = _dict(r)
        host = _s(r.get("host"), 255)
        if not host:
            continue
        out.append(
            {
                "type": _s(r.get("type"), 32) or "config",
                "host": host,
                "port": _i(r.get("port")),
                "raw": mask_secrets(_s(r.get("raw"), 300)),
            }
        )
    return out or None


def norm_middleware(items) -> list[dict]:
    out = []
    for m in _list(items):
        m = _dict(m)
        product = (_s(m.get("product"), 64) or "").lower()
        if not product:
            continue
        install = _s(m.get("install_path"))
        exe = _s(m.get("exe_path"))
        key = _s(m.get("instance_key"), 512) or f"{product}:{install or exe or 'default'}"[:512]
        out.append(
            {
                "instance_key": key,
                "product": product,
                "display_name": _s(m.get("display_name"), 128),
                "vendor": _s(m.get("vendor"), 128),
                "version": _s(m.get("version"), 128),
                "version_source": _s(m.get("version_source"), 64),
                "edition": _s(m.get("edition"), 128),
                "install_path": install,
                "exe_path": exe,
                "install_source": _s(m.get("install_source"), 32) or "unknown",
                "status": (_s(m.get("status"), 32) or "unknown").lower(),
                "pid": _i(m.get("pid")),
                "run_user": _s(m.get("run_user"), 255),
                "service_name": _s(m.get("service_name"), 255),
                "ports": _ports(m.get("ports")),
                "config_path": _s(m.get("config_path")),
                "config_summary": _json_safe(_dict(m.get("config_summary"))) or None,
                "references": _refs(m.get("references")),
                "install_date": _s(m.get("install_date"), 32),
                "detection_methods": [str(x)[:64] for x in _list(m.get("detection_methods"))][:20] or None,
            }
        )
    return out


def norm_databases(items) -> list[dict]:
    out = []
    for d in _list(items):
        d = _dict(d)
        product = (_s(d.get("product"), 64) or "").lower()
        if not product:
            continue
        ports = _ports(d.get("ports")) or []
        port = _i(d.get("port")) or (ports[0] if ports else None)
        if port and port not in ports:
            ports = sorted({*ports, port})
        inst = _s(d.get("instance_name"), 128)
        sid = _s(d.get("sid"), 128)
        install = _s(d.get("install_path"))
        key = _s(d.get("instance_key"), 512) or f"{product}:{sid or inst or install or port or 'default'}"[:512]
        out.append(
            {
                "instance_key": key,
                "product": product,
                "display_name": _s(d.get("display_name"), 128),
                "vendor": _s(d.get("vendor"), 128),
                "version": _s(d.get("version"), 128),
                "version_source": _s(d.get("version_source"), 64),
                "edition": _s(d.get("edition"), 128),
                "instance_name": inst,
                "sid": sid,
                "port": port,
                "ports": ports or None,
                "status": (_s(d.get("status"), 32) or "unknown").lower(),
                "pid": _i(d.get("pid")),
                "run_user": _s(d.get("run_user"), 255),
                "install_path": install,
                "exe_path": _s(d.get("exe_path")),
                "install_source": _s(d.get("install_source"), 32) or "unknown",
                "config_path": _s(d.get("config_path")),
                "data_path": _s(d.get("data_path")),
                "listener_info": _json_safe(_dict(d.get("listener"))) or None,
                "service_name": _s(d.get("service_name"), 255),
                "patch_info": _s(d.get("patch_info"), 4000),
                "detection_methods": [str(x)[:64] for x in _list(d.get("detection_methods"))][:20] or None,
            }
        )
    return out


# --------------------------------------------------------------------------
# server scalar fields
# --------------------------------------------------------------------------
_SERVER_CATEGORY = {
    "hostname": "os", "fqdn": "os", "os_name": "os", "os_distribution": "os", "os_version": "os",
    "os_build": "os", "kernel_version": "os", "architecture": "os",
    "manufacturer": "hardware", "model": "hardware", "serial_number": "hardware",
    "virtualization": "hardware", "cpu_model": "hardware", "cpu_sockets": "hardware",
    "cpu_cores": "hardware", "cpu_logical": "hardware", "memory_total_mb": "hardware",
    "disk_total_gb": "hardware",
    "primary_ip": "network", "primary_mac": "network", "default_gateway": "network", "dns_servers": "network",
    "firewall_status": "security",
}


def _set_tracked(server: Server, field: str, value, changes: ChangeLog) -> None:
    old = getattr(server, field)
    if value is None or old == value:
        return
    if field in _SERVER_CATEGORY and old is not None:
        changes.add(_SERVER_CATEGORY[field], "modified", f"server.{field}", field, old, value)
    setattr(server, field, value)


def _pick_primary(ifaces: list[dict], hint: str | None) -> tuple[str | None, str | None]:
    hint = _ip(hint)
    v4 = [r for r in ifaces if r["family"] == "ipv4" and is_routable_host_ip(r["address"])]
    if hint:
        for r in v4:
            if r["address"] == hint:
                return hint, r["mac"]
    up = [r for r in v4 if r["is_up"] is not False]
    pick = (up or v4 or [None])[0]
    return (pick["address"], pick["mac"]) if pick else (hint, None)


def apply_system(server: Server, payload: dict, ifaces: list[dict] | None, changes: ChangeLog) -> None:
    system, hw, net, sec = (_dict(payload.get(k)) for k in ("system", "hardware", "network", "security"))
    if system:
        for field, n in (
            ("hostname", 255), ("fqdn", 255), ("os_name", 255), ("os_distribution", 64),
            ("os_version", 128), ("os_build", 128), ("kernel_version", 255), ("architecture", 32),
            ("manufacturer", 128), ("model", 128), ("serial_number", 128), ("virtualization", 64),
        ):
            _set_tracked(server, field, _s(system.get(field), n), changes)
        fam = (_s(system.get("os_family"), 16) or "").lower()
        if fam in ("windows", "linux"):
            server.os_family = fam
        server.timezone = _s(system.get("timezone"), 64) or server.timezone
        boot = _dt(system.get("boot_time"))
        if boot:
            if server.boot_time and abs((boot - server.boot_time).total_seconds()) > 120:
                changes.add("os", "modified", "server.reboot", "boot_time", server.boot_time, boot)
            server.boot_time = boot
        server.uptime_seconds = _i(system.get("uptime_seconds")) or server.uptime_seconds
    if hw:
        _set_tracked(server, "cpu_model", _s(hw.get("cpu_model"), 255), changes)
        for field, src in (
            ("cpu_sockets", "cpu_sockets"), ("cpu_cores", "cpu_physical_cores"),
            ("cpu_logical", "cpu_logical_cores"), ("memory_total_mb", "memory_total_mb"),
        ):
            _set_tracked(server, field, _i(hw.get(src)), changes)
        server.swap_total_mb = _i(hw.get("swap_total_mb")) or server.swap_total_mb
        if "disks" in hw:
            total = sum(_f(d.get("size_gb")) or 0 for d in _list(hw.get("disks")) if isinstance(d, dict))
            if total:
                _set_tracked(server, "disk_total_gb", round(total, 1), changes)
    if net:
        if ifaces is not None:
            ip, mac = _pick_primary(ifaces, net.get("primary_ip"))
            _set_tracked(server, "primary_ip", ip, changes)
            _set_tracked(server, "primary_mac", mac, changes)
        _set_tracked(server, "default_gateway", _ip(net.get("default_gateway")), changes)
        if "dns_servers" in net:
            dns = [x for x in (_ip(d) for d in _list(net.get("dns_servers"))) if x]
            _set_tracked(server, "dns_servers", dns or None, changes)
    if sec:
        fw = _dict(sec.get("firewall"))
        if fw:
            _set_tracked(server, "firewall_status", (_s(fw.get("status"), 32) or "unknown").lower(), changes)
            server.firewall_detail = _json_safe(fw)
        new_settings = _json_safe(_dict(sec.get("settings"))) or None
        old_settings = server.security_settings or {}
        if new_settings is not None:
            if server.security_settings is not None:
                for k in sorted(set(old_settings) | set(new_settings)):
                    if old_settings.get(k) != new_settings.get(k):
                        changes.add("security", "modified", f"security.{k}", k, old_settings.get(k), new_settings.get(k))
            server.security_settings = new_settings


def assign_location(db: Session, server: Server, agent: Agent | None, ifaces: list[dict]) -> None:
    """Places the server into environment/subnet using enrollment info and its real IP."""
    if server.environment_id is None and agent is not None and agent.environment_id:
        server.environment_id = agent.environment_id
    if not server.primary_ip:
        return
    try:
        addr = ipaddress.ip_address(server.primary_ip)
    except ValueError:
        return
    q = select(Subnet)
    if server.environment_id:
        q = q.where(Subnet.environment_id == server.environment_id)
    best, best_len = None, -1
    for sn in db.scalars(q):
        try:
            net = ipaddress.ip_network(sn.cidr, strict=False)
        except ValueError:
            continue
        if addr.version == net.version and addr in net and net.prefixlen > best_len:
            best, best_len = sn, net.prefixlen
    if best is not None:
        server.subnet_id = best.id
        if server.environment_id is None:
            server.environment_id = best.environment_id
        return
    if server.environment_id is None:
        return
    cidr = next(
        (r["network_cidr"] for r in ifaces if r["address"] == server.primary_ip and r["network_cidr"]), None
    )
    if not cidr or cidr.endswith("/32"):
        return
    sn = Subnet(
        environment_id=server.environment_id,
        name=cidr,
        cidr=cidr,
        data_source="sample" if server.data_source == "sample" else "agent_derived",
    )
    db.add(sn)
    db.flush()
    server.subnet_id = sn.id


def _pkg_key_fn(new_items: list[dict], db: Session, server_id: int, kind: str):
    """Packages are keyed by name+arch; names installed in several versions (kernel) add the version."""
    counts: Counter = Counter((i["name"], i["arch"]) for i in new_items)
    rows = db.execute(
        select(ServerPackage.name, ServerPackage.arch).where(
            ServerPackage.server_id == server_id, ServerPackage.kind == kind
        )
    ).all()
    old_counts: Counter = Counter((n, a) for n, a in rows)
    multi = {k for k, c in counts.items() if c > 1} | {k for k, c in old_counts.items() if c > 1}

    def key(get):
        base = (get("name"), get("arch"))
        return (*base, get("version")) if base in multi else (*base, None)

    return key


def apply_payload(
    db: Session, server: Server, agent: Agent | None, payload: dict, changes: ChangeLog
) -> dict[str, int]:
    """Writes one inventory payload into the current-state tables. Returns per-section counts.

    Only sections present in the payload are touched, so a partially failed
    collection never wipes previously collected data.
    """
    counts: dict[str, int] = {}
    sid = server.id
    hw, net = _dict(payload.get("hardware")), _dict(payload.get("network"))
    ifaces = norm_interfaces(net) if "interfaces" in net else None
    apply_system(server, payload, ifaces, changes)

    if "disks" in hw:
        counts["disks"] = sync_children(
            db, sid, ServerDisk, norm_disks(hw), lambda g: g("device"), lambda g: f"disk {g('device')}",
            {"size_gb", "model"}, "hardware", changes,
        )
    if "filesystems" in hw:
        counts["filesystems"] = sync_children(
            db, sid, ServerFilesystem, norm_filesystems(hw), lambda g: g("mountpoint"),
            lambda g: f"filesystem {g('mountpoint')}", {"fstype", "total_gb"}, "hardware", changes,
        )
    if ifaces is not None:
        counts["interfaces"] = sync_children(
            db, sid, ServerInterface, ifaces, lambda g: (g("name"), g("address")),
            lambda g: f"{g('name')} {g('address') or ''}".strip(), {"mac", "prefix"}, "network", changes,
        )
    if "routes" in net:
        counts["routes"] = sync_children(
            db, sid, ServerRoute, norm_routes(net), lambda g: (g("destination"), g("gateway"), g("interface")),
            lambda g: f"route {g('destination')} via {g('gateway') or '-'}", set(), "network", changes,
        )
    ports = None
    if "listening_ports" in net:
        ports = norm_ports(net)
        counts["ports"] = sync_children(
            db, sid, ServerPort, ports, lambda g: (g("protocol"), g("address"), g("port")),
            lambda g: f"{g('protocol')}/{g('port')} ({g('address')}) {g('process_name') or ''}".strip(),
            {"process_name"}, "port", changes, quiet=_volatile_port,
        )
    conns = None
    if "connections" in net:
        conns = norm_connections(net)
        counts["connections"] = replace_all(db, sid, ServerConnection, conns)
    if "processes" in payload:
        counts["processes"] = replace_all(db, sid, ServerProcess, norm_processes(payload.get("processes")))
    if "services" in payload:
        counts["services"] = sync_children(
            db, sid, ServerService, norm_services(payload.get("services")), lambda g: g("name"),
            lambda g: f"service {g('name')}", {"status", "start_type", "run_as", "exe_path"}, "service", changes,
        )
    for section, kind in (("packages", "package"), ("software", "software")):
        if section in payload:
            items = norm_packages(payload.get(section), kind)
            base_key = _pkg_key_fn(items, db, sid, kind)
            # scope the sync to this kind only
            counts[section] = _sync_packages(db, sid, kind, items, base_key, changes)
    if "accounts" in payload:
        counts["accounts"] = sync_children(
            db, sid, ServerAccount, norm_accounts(_dict(payload.get("accounts"))),
            lambda g: (g("kind"), g("name")), lambda g: f"{g('kind')} {g('name')}",
            {"is_admin", "disabled", "members", "shell", "account_id"}, "account", changes,
        )
    mw = None
    if "middleware" in payload:
        mw = norm_middleware(payload.get("middleware"))
        counts["middleware"] = sync_children(
            db, sid, MiddlewareInstance, mw, lambda g: g("instance_key"),
            lambda g: f"{g('product')} [{g('install_path') or g('exe_path') or g('instance_key')}]",
            {"version", "edition", "status", "install_path", "config_path", "ports", "run_user", "service_name"},
            "middleware", changes,
        )
    if "databases" in payload:
        counts["databases"] = sync_children(
            db, sid, DatabaseInstance, norm_databases(payload.get("databases")), lambda g: g("instance_key"),
            lambda g: f"{g('product')} [{g('sid') or g('instance_name') or g('instance_key')}]",
            {"version", "edition", "status", "port", "install_path", "config_path", "sid", "instance_name", "patch_info"},
            "database", changes,
        )

    db.flush()
    if ifaces is not None:
        assign_location(db, server, agent, ifaces)

    # topology is derived from what was really observed in this payload
    from .topology import update_links  # local import: avoids a circular dependency

    own_ports = None
    if ports is not None:
        own_ports = {(p["protocol"], p["port"]) for p in ports}
    update_links(db, server, conns, mw, own_ports)
    return counts


def _sync_packages(db: Session, sid: int, kind: str, items: list[dict], key_fn, changes: ChangeLog) -> int:
    rows = db.scalars(
        select(ServerPackage).where(ServerPackage.server_id == sid, ServerPackage.kind == kind)
    ).all()
    existing: dict = {}
    for r in rows:
        k = key_fn(lambda f, r=r: getattr(r, f, None))
        if k in existing:
            db.delete(r)
        else:
            existing[k] = r
    seen: set = set()
    new_rows = []
    for item in items:
        k = key_fn(item.get)
        if k in seen:
            continue
        seen.add(k)
        row = existing.get(k)
        label = f"{item['name']}" + (f".{item['arch']}" if item["arch"] else "")
        if row is None:
            new_rows.append({"server_id": sid, **item})
            changes.add(kind, "added", label, "version", None, item["version"])
            continue
        if row.version != item["version"]:
            changes.add(kind, "modified", label, "version", row.version, item["version"])
        for f, v in item.items():
            if getattr(row, f) != v:
                setattr(row, f, v)
    for k, r in existing.items():
        if k not in seen:
            label = f"{r.name}" + (f".{r.arch}" if r.arch else "")
            changes.add(kind, "removed", label, "version", r.version, None)
            db.delete(r)
    if new_rows:
        db.execute(insert(ServerPackage), new_rows)
    return len(seen)


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------
def ingest_inventory(
    db: Session,
    server: Server,
    agent: Agent | None,
    payload: dict,
    *,
    payload_sha256: str | None,
    payload_bytes: int | None,
    integrity_verified: bool,
    data_source: str = "agent",
    run_post_processing: bool = True,
) -> CollectionRun:
    now = utcnow()
    baseline = server.last_collected_at is None
    changes = ChangeLog(baseline)
    errors = [
        {"section": str(_dict(e).get("section"))[:64], "message": mask_secrets(str(_dict(e).get("message"))[:500])}
        for e in _list(payload.get("errors"))[:200]
    ]

    run = CollectionRun(
        agent_id=agent.id if agent else None,
        server_id=server.id,
        received_at=now,
        collected_at=_dt(payload.get("collected_at")),
        duration_ms=_i(payload.get("duration_ms")),
        status="partial" if errors else "success",
        payload_sha256=payload_sha256,
        payload_bytes=payload_bytes,
        integrity_verified=integrity_verified,
        agent_version=_s(payload.get("agent_version"), 32),
        errors=errors or None,
        is_baseline=baseline,
        data_source=data_source,
    )
    db.add(run)
    db.flush()

    counts = apply_payload(db, server, agent, payload, changes)
    run.section_counts = counts
    run.changes_count = changes.total
    server.last_collected_at = now
    server.is_active = True
    if changes.items:
        db.execute(
            insert(AssetChange),
            [{"server_id": server.id, "run_id": run.id, "detected_at": now, **c} for c in changes.items],
        )

    db.add(
        CollectionSnapshot(
            run_id=run.id,
            server_id=server.id,
            payload_gz=gzip.compress(json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")),
        )
    )
    db.flush()
    old = db.scalars(
        select(CollectionSnapshot.id)
        .where(CollectionSnapshot.server_id == server.id)
        .order_by(CollectionSnapshot.id.desc())
        .offset(settings.snapshot_retention)
    ).all()
    if old:
        db.execute(delete(CollectionSnapshot).where(CollectionSnapshot.id.in_(old)))

    if run_post_processing:
        try:
            from .eol import evaluate_server_eol
            from .vuln_match import match_server

            match_server(db, server, actor="system")
            evaluate_server_eol(db, server)
        except Exception as exc:  # matching must never lose collected inventory
            log.exception("post-processing failed for server %s", server.id)
            run.errors = (run.errors or []) + [{"section": "vuln_match", "message": str(exc)[:500]}]
    return run
