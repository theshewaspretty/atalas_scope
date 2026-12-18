"""Inventory read API: generic tables, server detail, dashboard, topology, raw snapshots."""
from __future__ import annotations

import gzip
import json
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..catalog import ROLE_BY_PRODUCT
from ..database import get_db
from ..deps import ROLE_RANK, require_admin, require_operator, require_viewer
from ..models import (
    Agent,
    AssetFinding,
    CollectionRun,
    CollectionSnapshot,
    DatabaseInstance,
    DiscoveredHost,
    Environment,
    EolFinding,
    MiddlewareInstance,
    Server,
    ServerDisk,
    ServerFilesystem,
    ServerInterface,
    Subnet,
    TopologyLink,
    User,
    Vulnerability,
)
from ..services import tables
from ..services.dashboard import build_summary
from ..services.topology import build_topology

router = APIRouter(prefix="/api/v1", tags=["inventory"])
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def iso(dt):
    return dt.isoformat(timespec="seconds") + "Z" if dt else None


def _table_for(table_id: str, user: User) -> tables.TableDef:
    try:
        td = tables.get_table(table_id)
    except tables.TableError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "존재하지 않는 테이블입니다.") from None
    if ROLE_RANK.get(user.role, 0) < ROLE_RANK[td.min_role]:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "권한이 없습니다.")
    return td


def download_headers(filename: str) -> dict:
    return {"Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}"}


# ---- generic tables -----------------------------------------------------------
@router.get("/tables")
def list_tables(user: User = Depends(require_viewer)):
    return [
        {"id": td.id, "title": td.title, "description": td.description}
        for td in tables.TABLES.values()
        if ROLE_RANK.get(user.role, 0) >= ROLE_RANK[td.min_role]
    ]


@router.get("/tables/{table_id}/meta")
def table_meta(table_id: str, user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    return tables.meta(db, _table_for(table_id, user))


@router.get("/tables/{table_id}/export")
def table_export(table_id: str, request: Request, user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    td = _table_for(table_id, user)
    try:
        data = tables.export_xlsx(db, td, dict(request.query_params), user.username)
    except tables.TableError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None
    return Response(data, media_type=XLSX, headers=download_headers(f"{td.title}.xlsx"))


@router.get("/tables/{table_id}")
def table_rows(table_id: str, request: Request, user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    td = _table_for(table_id, user)
    try:
        return tables.query(db, td, dict(request.query_params))
    except tables.TableError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None


# ---- dashboard / topology -------------------------------------------------------
@router.get("/dashboard/summary")
def dashboard_summary(real_only: bool = False, _: User = Depends(require_viewer), db: Session = Depends(get_db)):
    return build_summary(db, real_only)


@router.get("/topology")
def topology(include_sample: bool = True, _: User = Depends(require_viewer), db: Session = Depends(get_db)):
    return build_topology(db, include_sample)


# ---- environments (read) --------------------------------------------------------
@router.get("/environments")
def environments(_: User = Depends(require_viewer), db: Session = Depends(get_db)):
    counts = dict(
        db.execute(
            select(Server.environment_id, func.count()).where(Server.is_active.is_(True)).group_by(Server.environment_id)
        ).all()
    )
    sub_counts = dict(
        db.execute(select(Server.subnet_id, func.count()).where(Server.is_active.is_(True)).group_by(Server.subnet_id)).all()
    )
    out = []
    for e in db.scalars(select(Environment).order_by(Environment.sort_order, Environment.id)):
        out.append({
            "id": e.id, "code": e.code, "name": e.name, "env_type": e.env_type, "provider": e.provider,
            "region": e.region, "cloud_vpc_id": e.cloud_vpc_id, "cidr": e.cidr, "description": e.description,
            "sort_order": e.sort_order, "data_source": e.data_source, "server_count": counts.get(e.id, 0),
            "subnets": [
                {"id": s.id, "name": s.name, "cidr": s.cidr, "zone": s.zone, "cloud_subnet_id": s.cloud_subnet_id,
                 "data_source": s.data_source, "server_count": sub_counts.get(s.id, 0)}
                for s in sorted(e.subnets, key=lambda x: x.cidr)
            ],
        })
    return out


# ---- server detail ----------------------------------------------------------------
def _server_or_404(db: Session, server_id: int) -> Server:
    server = db.get(Server, server_id)
    if server is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "서버를 찾을 수 없습니다.")
    return server


@router.get("/servers/{server_id}")
def server_detail(server_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)):
    s = _server_or_404(db, server_id)
    env = db.get(Environment, s.environment_id) if s.environment_id else None
    subnet = db.get(Subnet, s.subnet_id) if s.subnet_id else None
    agents = db.scalars(select(Agent).where(Agent.server_id == s.id).order_by(Agent.id.desc())).all()
    mw = db.scalars(select(MiddlewareInstance).where(MiddlewareInstance.server_id == s.id)).all()
    dbs = db.scalars(select(DatabaseInstance).where(DatabaseInstance.server_id == s.id)).all()

    vuln = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0, "needs_review": 0, "open": 0}
    for sev, mstatus, n in db.execute(
        select(Vulnerability.severity, AssetFinding.match_status, func.count())
        .join(Vulnerability, Vulnerability.id == AssetFinding.vulnerability_id)
        .where(AssetFinding.server_id == s.id, AssetFinding.is_present.is_(True),
               AssetFinding.status.in_(("open", "in_progress")))
        .group_by(Vulnerability.severity, AssetFinding.match_status)
    ):
        vuln["open"] += n
        if mstatus == "needs_review":
            vuln["needs_review"] += n
        else:
            vuln[sev if sev in vuln else "None"] += n

    names = dict(db.execute(select(Server.id, Server.hostname)).all())
    links = []
    for l in db.scalars(
        select(TopologyLink).where(or_(TopologyLink.source_server_id == s.id, TopologyLink.target_server_id == s.id))
        .order_by(TopologyLink.confidence, TopologyLink.target_port)
    ):
        links.append({
            "id": l.id,
            "direction": "outbound" if l.source_server_id == s.id else "inbound",
            "source_server_id": l.source_server_id, "source": names.get(l.source_server_id) or l.source_ip,
            "target_server_id": l.target_server_id,
            "target": names.get(l.target_server_id) or l.target_ip or l.target_host,
            "target_port": l.target_port, "protocol": l.protocol, "confidence": l.confidence,
            "evidence_type": l.evidence_type, "evidence": l.evidence, "source_component": l.source_component,
            "target_component": l.target_component, "last_seen_at": iso(l.last_seen_at),
        })

    last_run = db.scalar(select(CollectionRun).where(CollectionRun.server_id == s.id).order_by(CollectionRun.id.desc()).limit(1))
    roles = sorted({ROLE_BY_PRODUCT[m.product] for m in mw if m.product in ROLE_BY_PRODUCT}) + (["DB"] if dbs else [])
    return {
        "server": {
            "id": s.id, "asset_key": s.asset_key, "hostname": s.hostname, "fqdn": s.fqdn,
            "primary_ip": s.primary_ip, "primary_mac": s.primary_mac, "os_family": s.os_family, "os_name": s.os_name,
            "os_distribution": s.os_distribution, "os_version": s.os_version, "os_build": s.os_build,
            "kernel_version": s.kernel_version, "architecture": s.architecture, "timezone": s.timezone,
            "boot_time": iso(s.boot_time), "uptime_seconds": s.uptime_seconds, "manufacturer": s.manufacturer,
            "model": s.model, "serial_number": s.serial_number, "virtualization": s.virtualization,
            "cpu_model": s.cpu_model, "cpu_sockets": s.cpu_sockets, "cpu_cores": s.cpu_cores,
            "cpu_logical": s.cpu_logical, "memory_total_mb": s.memory_total_mb, "swap_total_mb": s.swap_total_mb,
            "disk_total_gb": s.disk_total_gb, "default_gateway": s.default_gateway, "dns_servers": s.dns_servers,
            "firewall_status": s.firewall_status, "firewall_detail": s.firewall_detail,
            "security_settings": s.security_settings, "cloud_instance_id": s.cloud_instance_id,
            "data_source": s.data_source, "is_active": s.is_active, "first_seen_at": iso(s.first_seen_at),
            "last_collected_at": iso(s.last_collected_at), "roles": roles,
        },
        "environment": None if env is None else {"id": env.id, "code": env.code, "name": env.name, "env_type": env.env_type},
        "subnet": None if subnet is None else {"id": subnet.id, "name": subnet.name, "cidr": subnet.cidr},
        "agents": [
            {"id": a.id, "agent_uid": a.agent_uid, "status": a.status, "health": a.health, "version": a.version,
             "collect_interval_sec": a.collect_interval_sec, "last_seen_at": iso(a.last_seen_at),
             "last_collect_at": iso(a.last_collect_at), "last_error": a.last_error, "data_source": a.data_source}
            for a in agents
        ],
        "disks": [
            {"device": d.device, "model": d.model, "serial": d.serial, "media_type": d.media_type, "size_gb": d.size_gb}
            for d in db.scalars(select(ServerDisk).where(ServerDisk.server_id == s.id).order_by(ServerDisk.device))
        ],
        "filesystems": [
            {"mountpoint": f.mountpoint, "device": f.device, "fstype": f.fstype, "total_gb": f.total_gb,
             "used_gb": f.used_gb, "use_pct": f.use_pct}
            for f in db.scalars(select(ServerFilesystem).where(ServerFilesystem.server_id == s.id).order_by(ServerFilesystem.mountpoint))
        ],
        "interfaces": [
            {"name": i.name, "mac": i.mac, "family": i.family, "address": i.address, "prefix": i.prefix,
             "network_cidr": i.network_cidr, "is_up": i.is_up, "mtu": i.mtu, "speed_mbps": i.speed_mbps}
            for i in db.scalars(select(ServerInterface).where(ServerInterface.server_id == s.id).order_by(ServerInterface.name))
        ],
        "middleware": [
            {"id": m.id, "product": m.product, "name": m.display_name or m.product, "version": m.version,
             "version_source": m.version_source, "edition": m.edition, "status": m.status, "ports": m.ports,
             "pid": m.pid, "run_user": m.run_user, "service_name": m.service_name, "install_path": m.install_path,
             "exe_path": m.exe_path, "config_path": m.config_path, "config_summary": m.config_summary,
             "references": m.references, "install_source": m.install_source, "install_date": m.install_date,
             "detection_methods": m.detection_methods}
            for m in mw
        ],
        "databases": [
            {"id": d.id, "product": d.product, "name": d.display_name or d.product, "version": d.version,
             "version_source": d.version_source, "edition": d.edition, "instance_name": d.instance_name, "sid": d.sid,
             "port": d.port, "ports": d.ports, "status": d.status, "pid": d.pid, "run_user": d.run_user,
             "service_name": d.service_name, "install_path": d.install_path, "exe_path": d.exe_path,
             "config_path": d.config_path, "data_path": d.data_path, "listener_info": d.listener_info,
             "patch_info": d.patch_info, "install_source": d.install_source, "detection_methods": d.detection_methods}
            for d in dbs
        ],
        "vuln": vuln,
        "eol": [
            {"component_type": e.component_type, "product": e.product, "version": e.version, "cycle": e.cycle,
             "status": e.status, "eol_date": e.eol_date, "latest": e.latest}
            for e in db.scalars(select(EolFinding).where(EolFinding.server_id == s.id).order_by(EolFinding.component_type))
        ],
        "links": links,
        "last_run": None if last_run is None else {
            "id": last_run.id, "received_at": iso(last_run.received_at), "status": last_run.status,
            "section_counts": last_run.section_counts, "errors": last_run.errors,
            "integrity_verified": last_run.integrity_verified, "duration_ms": last_run.duration_ms,
        },
    }


class ServerPatch(BaseModel):
    environment_id: int | None = Field(default=None)
    subnet_id: int | None = Field(default=None)
    clear_subnet: bool = False


@router.patch("/servers/{server_id}")
def patch_server(server_id: int, body: ServerPatch, _: User = Depends(require_operator), db: Session = Depends(get_db)):
    """Manual placement of a server (environment / subnet). Collected attributes are never edited by hand."""
    s = _server_or_404(db, server_id)
    if body.environment_id is not None:
        if db.get(Environment, body.environment_id) is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "환경을 찾을 수 없습니다.")
        if s.environment_id != body.environment_id:
            s.environment_id, s.subnet_id = body.environment_id, None
    if body.subnet_id is not None:
        sn = db.get(Subnet, body.subnet_id)
        if sn is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "서브넷을 찾을 수 없습니다.")
        s.subnet_id, s.environment_id = sn.id, sn.environment_id
    elif body.clear_subnet:
        s.subnet_id = None
    db.commit()
    return {"ok": True}


@router.delete("/servers/{server_id}")
def delete_server(server_id: int, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Removes a decommissioned server with its inventory and history. Bound agents are revoked."""
    s = _server_or_404(db, server_id)
    for a in db.scalars(select(Agent).where(Agent.server_id == s.id)):
        a.status, a.health = "revoked", "revoked"
    db.delete(s)
    db.commit()
    return {"ok": True}


@router.get("/snapshots/{run_id}")
def raw_snapshot(run_id: int, _: User = Depends(require_operator), db: Session = Depends(get_db)):
    """Raw payload of one collection run (as received; secrets already masked by the agent)."""
    snap = db.scalar(select(CollectionSnapshot).where(CollectionSnapshot.run_id == run_id))
    if snap is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "보관된 원본 스냅샷이 없습니다(보관 주기 경과).")
    return json.loads(gzip.decompress(snap.payload_gz).decode("utf-8"))


class HostPatch(BaseModel):
    status: str = Field(pattern="^(unmanaged|ignored)$")


@router.patch("/discovered-hosts/{host_id}")
def patch_host(host_id: int, body: HostPatch, _: User = Depends(require_operator), db: Session = Depends(get_db)):
    host = db.get(DiscoveredHost, host_id)
    if host is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "대상을 찾을 수 없습니다.")
    host.status = body.status
    db.commit()
    return {"ok": True}
