"""Topology model built only from collected data.

Link confidence
---------------
* ``confirmed`` - an agent observed the live TCP socket (evidence_type=socket).
* ``inferred``  - derived from a configuration reference (proxy_pass, JDBC URL...)
                  without an observed socket (evidence_type=config).
Nothing is drawn from naming conventions or guesses.
"""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from datetime import timedelta

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from ..catalog import ROLE_BY_PRODUCT
from ..config import get_settings
from ..models import (
    Agent,
    AssetFinding,
    DatabaseInstance,
    DiscoveredHost,
    Environment,
    EolFinding,
    MiddlewareInstance,
    Server,
    ServerInterface,
    ServerPort,
    Subnet,
    TopologyLink,
    Vulnerability,
    utcnow,
)
from ..security import mask_secrets

settings = get_settings()
_ESTABLISHED = {"ESTABLISHED", "ESTAB", "CONNECTED", "ESTABLISHED_"}
_LOCAL_NAMES = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _is_private_host(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_private and not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified)


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


class IpIndex:
    """ip -> candidate servers. Overlapping CIDRs across VPCs are never guessed."""

    def __init__(self, db: Session):
        self.by_ip: dict[str, list[tuple[int, int | None]]] = defaultdict(list)
        rows = db.execute(
            select(ServerInterface.address, ServerInterface.server_id, Server.environment_id)
            .join(Server, Server.id == ServerInterface.server_id)
            .where(ServerInterface.address.is_not(None), Server.is_active.is_(True))
        )
        for ip, sid, env in rows:
            if not _is_loopback(ip) and (sid, env) not in self.by_ip[ip]:
                self.by_ip[ip].append((sid, env))

    def resolve(self, ip: str, env_id: int | None) -> int | None:
        cands = self.by_ip.get(ip) or []
        if len(cands) == 1:
            return cands[0][0]
        same_env = [c for c in cands if c[1] == env_id]
        return same_env[0][0] if len(same_env) == 1 else None


def _component_map(db: Session, server_ids: set[int]) -> dict[tuple[int, int], str]:
    out: dict[tuple[int, int], str] = {}
    if not server_ids:
        return out
    for sid, product, ports in db.execute(
        select(MiddlewareInstance.server_id, MiddlewareInstance.product, MiddlewareInstance.ports).where(
            MiddlewareInstance.server_id.in_(server_ids)
        )
    ):
        for p in ports or []:
            out.setdefault((sid, p), f"middleware:{product}")
    for sid, product, port, ports in db.execute(
        select(
            DatabaseInstance.server_id, DatabaseInstance.product, DatabaseInstance.port, DatabaseInstance.ports
        ).where(DatabaseInstance.server_id.in_(server_ids))
    ):
        for p in {*(ports or []), *([port] if port else [])}:
            out[(sid, p)] = f"database:{product}"
    return out


def _node(server_id: int | None, ip: str | None) -> str:
    return f"s{server_id}" if server_id else f"ip{ip}"


def update_links(
    db: Session,
    server: Server,
    conns: list[dict] | None,
    middleware: list[dict] | None,
    own_ports: set[tuple[str, int]] | None,
) -> None:
    now = utcnow()
    index = IpIndex(db)
    own_ips = {ip for ip, cands in index.by_ip.items() if any(sid == server.id for sid, _ in cands)}
    if own_ports is None:
        own_ports = {
            (proto, port)
            for proto, port in db.execute(
                select(ServerPort.protocol, ServerPort.port).where(ServerPort.server_id == server.id)
            )
        }
    source_tag = "sample" if server.data_source == "sample" else "agent"
    wanted: dict[str, dict] = {}
    unmanaged: dict[str, set[int]] = defaultdict(set)

    # ---- confirmed: observed sockets ---------------------------------------
    for c in conns or []:
        if c["protocol"] != "tcp":
            continue
        state = (c.get("state") or "").upper()
        if state and state not in _ESTABLISHED:
            continue
        rip, rport, lport = c["remote_address"], c["remote_port"], c["local_port"]
        if not rip or not rport or not lport or _is_loopback(rip) or rip in own_ips:
            continue
        peer_id = index.resolve(rip, server.environment_id)
        if peer_id is None and not _is_private_host(rip):
            continue  # public / unresolvable peers are not part of the managed topology
        inbound = ("tcp", lport) in own_ports
        if inbound:
            src_id, src_ip, dst_id, dst_ip, port = peer_id, (None if peer_id else rip), server.id, None, lport
        else:
            src_id, src_ip, dst_id, dst_ip, port = server.id, None, peer_id, (None if peer_id else rip), rport
        if peer_id is None:
            unmanaged[rip].add(port)
        key = f"{_node(src_id, src_ip)}|{_node(dst_id, dst_ip)}|tcp|{port}|socket"
        wanted.setdefault(
            key,
            {
                "source_server_id": src_id, "source_ip": src_ip,
                "target_server_id": dst_id, "target_ip": dst_ip, "target_host": None,
                "target_port": port, "protocol": "tcp",
                "confidence": "confirmed", "evidence_type": "socket",
                "evidence": f"{server.hostname} 에서 관측된 TCP 세션 "
                f"({c.get('local_address')}:{lport} ↔ {rip}:{rport}, process={c.get('process_name') or '-'})",
                "source_component": None if inbound else (c.get("process_name") or None),
            },
        )

    # ---- inferred: configuration references ---------------------------------
    config_keys: set[str] = set()
    for m in middleware or []:
        for ref in m.get("references") or []:
            host, port = (ref.get("host") or "").strip(), ref.get("port")
            if not host:
                continue
            dst_id = dst_ip = None
            if host.lower() in _LOCAL_NAMES or _is_loopback(host):
                dst_id = server.id
            else:
                try:
                    ipaddress.ip_address(host)
                    dst_id = index.resolve(host, server.environment_id)
                    dst_ip = None if dst_id else host
                except ValueError:
                    h = host.lower()
                    ids = db.scalars(
                        select(Server.id).where(
                            Server.is_active.is_(True),
                            or_(func.lower(Server.hostname) == h, func.lower(Server.fqdn) == h),
                        )
                    ).all()
                    dst_id = ids[0] if len(ids) == 1 else None
            key = f"s{server.id}|{_node(dst_id, dst_ip or host)}|tcp|{port}|config|{m['product']}"
            config_keys.add(key)
            wanted.setdefault(
                key,
                {
                    "source_server_id": server.id, "source_ip": None,
                    "target_server_id": dst_id, "target_ip": dst_ip,
                    "target_host": None if dst_id else host,
                    "target_port": port, "protocol": "tcp",
                    "confidence": "inferred", "evidence_type": "config",
                    "evidence": mask_secrets(
                        f"{m['product']} 설정 참조({ref.get('type')}): {ref.get('raw') or host}"
                        f" — 설정 파일 기준이며 실제 세션은 관측되지 않음"
                    ),
                    "source_component": f"middleware:{m['product']}",
                },
            )

    # ---- resolve target components and upsert -------------------------------
    comp = _component_map(db, {w["target_server_id"] for w in wanted.values() if w["target_server_id"]})
    existing = {}
    keys = list(wanted)
    for i in range(0, len(keys), 400):
        for row in db.scalars(select(TopologyLink).where(TopologyLink.link_key.in_(keys[i : i + 400]))):
            existing[row.link_key] = row
    for key, w in wanted.items():
        w["target_component"] = comp.get((w["target_server_id"], w["target_port"])) if w["target_server_id"] else None
        row = existing.get(key)
        if row is None:
            db.add(TopologyLink(link_key=key, observer_server_id=server.id, data_source=source_tag, **w))
        else:
            row.last_seen_at = now
            row.evidence = w["evidence"]
            row.target_component = w["target_component"]
            row.source_component = w["source_component"] or row.source_component

    if middleware is not None:
        # config references that disappeared from this server's configuration
        stale = db.scalars(
            select(TopologyLink).where(
                TopologyLink.observer_server_id == server.id, TopologyLink.evidence_type == "config"
            )
        ).all()
        for row in stale:
            if row.link_key not in config_keys:
                db.delete(row)

    # ---- unregistered hosts --------------------------------------------------
    for ip, ports in unmanaged.items():
        host = db.scalar(select(DiscoveredHost).where(DiscoveredHost.ip == ip))
        if host is None:
            host = DiscoveredHost(
                ip=ip, source="connection_peer", environment_id=server.environment_id,
                evidence={"seen_by": [server.hostname], "ports": sorted(ports)[:30]},
                data_source=source_tag,
            )
            db.add(host)
        else:
            ev = dict(host.evidence or {})
            ev["seen_by"] = sorted({*ev.get("seen_by", []), server.hostname})[:20]
            ev["ports"] = sorted({*ev.get("ports", []), *ports})[:30]
            host.evidence = ev
            host.last_seen_at = now
    if own_ips:
        db.execute(delete(DiscoveredHost).where(DiscoveredHost.ip.in_(own_ips)))


def prune_stale_links(db: Session) -> int:
    cutoff = utcnow() - timedelta(days=settings.link_retention_days)
    res = db.execute(
        delete(TopologyLink).where(TopologyLink.evidence_type == "socket", TopologyLink.last_seen_at < cutoff)
    )
    return res.rowcount or 0


# --------------------------------------------------------------------------
# read model for the topology view
# --------------------------------------------------------------------------
def build_topology(db: Session, include_sample: bool = True) -> dict:
    envs = db.scalars(select(Environment).order_by(Environment.sort_order, Environment.id)).all()
    subnets = db.scalars(select(Subnet).order_by(Subnet.cidr)).all()
    sq = select(Server).where(Server.is_active.is_(True))
    if not include_sample:
        sq = sq.where(Server.data_source != "sample")
    servers = db.scalars(sq.order_by(Server.hostname)).all()
    ids = {s.id for s in servers}

    health: dict[int, str] = {}
    for sid, h in db.execute(select(Agent.server_id, Agent.health).where(Agent.status == "active")):
        if sid:
            health[sid] = h

    mw_by: dict[int, list] = defaultdict(list)
    for m in db.scalars(select(MiddlewareInstance)):
        if m.server_id in ids:
            mw_by[m.server_id].append(
                {"id": m.id, "product": m.product, "name": m.display_name or m.product,
                 "version": m.version, "status": m.status, "ports": m.ports or []}
            )
    db_by: dict[int, list] = defaultdict(list)
    for d in db.scalars(select(DatabaseInstance)):
        if d.server_id in ids:
            db_by[d.server_id].append(
                {"id": d.id, "product": d.product, "name": d.display_name or d.product, "version": d.version,
                 "status": d.status, "port": d.port, "sid": d.sid or d.instance_name}
            )

    vuln: dict[int, dict] = defaultdict(lambda: {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "needs_review": 0, "open": 0})
    rows = db.execute(
        select(AssetFinding.server_id, Vulnerability.severity, AssetFinding.match_status, func.count())
        .join(Vulnerability, Vulnerability.id == AssetFinding.vulnerability_id)
        .where(AssetFinding.is_present.is_(True), AssetFinding.status.in_(("open", "in_progress")))
        .group_by(AssetFinding.server_id, Vulnerability.severity, AssetFinding.match_status)
    )
    for sid, sev, mstatus, n in rows:
        v = vuln[sid]
        v["open"] += n
        if mstatus == "needs_review":
            v["needs_review"] += n
        elif sev in v:
            v[sev] += n

    eol_ids = set(db.scalars(select(EolFinding.server_id).where(EolFinding.status == "eol")))

    out_servers = []
    for s in servers:
        roles = sorted({ROLE_BY_PRODUCT[m["product"]] for m in mw_by[s.id] if m["product"] in ROLE_BY_PRODUCT})
        if db_by[s.id]:
            roles.append("DB")
        out_servers.append(
            {
                "id": s.id, "hostname": s.hostname, "primary_ip": s.primary_ip,
                "environment_id": s.environment_id, "subnet_id": s.subnet_id,
                "os_family": s.os_family, "os_name": s.os_name, "os_version": s.os_version,
                "agent_health": health.get(s.id, "none"), "data_source": s.data_source,
                "roles": roles, "middleware": mw_by[s.id], "databases": db_by[s.id],
                "vuln": dict(vuln[s.id]), "has_eol": s.id in eol_ids,
            }
        )

    links = []
    for link in db.scalars(select(TopologyLink).order_by(TopologyLink.id)):
        if (link.source_server_id and link.source_server_id not in ids) or (
            link.target_server_id and link.target_server_id not in ids
        ):
            continue
        links.append(
            {
                "id": link.id, "source_server_id": link.source_server_id, "source_ip": link.source_ip,
                "target_server_id": link.target_server_id, "target_ip": link.target_ip,
                "target_host": link.target_host, "target_port": link.target_port, "protocol": link.protocol,
                "confidence": link.confidence, "evidence_type": link.evidence_type, "evidence": link.evidence,
                "source_component": link.source_component, "target_component": link.target_component,
                "last_seen_at": link.last_seen_at.isoformat() + "Z", "data_source": link.data_source,
            }
        )

    hosts = [
        {"id": h.id, "ip": h.ip, "hostname": h.hostname, "environment_id": h.environment_id,
         "source": h.source, "evidence": h.evidence, "data_source": h.data_source}
        for h in db.scalars(select(DiscoveredHost).where(DiscoveredHost.status == "unmanaged"))
        if include_sample or h.data_source != "sample"
    ]
    return {
        "environments": [
            {"id": e.id, "code": e.code, "name": e.name, "env_type": e.env_type, "provider": e.provider,
             "region": e.region, "cidr": e.cidr, "cloud_vpc_id": e.cloud_vpc_id}
            for e in envs
        ],
        "subnets": [
            {"id": s.id, "environment_id": s.environment_id, "name": s.name, "cidr": s.cidr,
             "zone": s.zone, "data_source": s.data_source}
            for s in subnets
        ],
        "servers": out_servers,
        "links": links,
        "unmanaged_hosts": hosts,
        "generated_at": utcnow().isoformat() + "Z",
    }
