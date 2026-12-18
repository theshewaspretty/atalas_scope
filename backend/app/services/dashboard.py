"""Dashboard aggregates. Every number carries a link to the list it was counted from."""
from __future__ import annotations

from datetime import timedelta
from urllib.parse import urlencode

from sqlalchemy import and_, case, func, select
from sqlalchemy.orm import Session

from ..models import (
    Agent,
    AssetChange,
    AssetFinding,
    DatabaseInstance,
    DiscoveredHost,
    Environment,
    EolFinding,
    MiddlewareInstance,
    Server,
    SyncRun,
    Vulnerability,
    utcnow,
)

S, E, F, V = Server, Environment, AssetFinding, Vulnerability
OPEN = ("open", "in_progress")


def _link(table: str, **filters) -> str:
    qs = urlencode({k: v for k, v in filters.items() if v is not None})
    return f"/tables/{table}" + (f"?{qs}" if qs else "")


def build_summary(db: Session, real_only: bool = False) -> dict:
    now = utcnow()
    active = [S.is_active.is_(True)]
    if real_only:
        active.append(S.data_source != "sample")
    src = {"f_data_source__ne": "sample"} if real_only else {}

    def count_servers(*conds) -> int:
        return db.scalar(select(func.count()).select_from(S).outerjoin(E, E.id == S.environment_id).where(*active, *conds)) or 0

    total = count_servers()
    onprem = count_servers(E.env_type == "onprem")
    cloud = count_servers(E.env_type == "cloud")
    windows = count_servers(S.os_family == "windows")
    linux = count_servers(S.os_family == "linux")
    new_7d = count_servers(S.first_seen_at >= now - timedelta(days=7))
    sample_servers = db.scalar(select(func.count()).select_from(S).where(S.is_active.is_(True), S.data_source == "sample")) or 0

    # ---- per environment ----------------------------------------------------
    env_rows = db.execute(
        select(
            E.id, E.code, E.name, E.env_type,
            func.count(S.id),
            func.coalesce(func.sum(case((S.os_family == "windows", 1), else_=0)), 0),
            func.coalesce(func.sum(case((S.os_family == "linux", 1), else_=0)), 0),
        )
        .select_from(E)
        .outerjoin(S, and_(S.environment_id == E.id, *active))
        .group_by(E.id, E.code, E.name, E.env_type, E.sort_order)
        .order_by(E.sort_order, E.id)
    ).all()
    vuln_env = {
        env_id: (n_open, n_crit, n_high)
        for env_id, n_open, n_crit, n_high in db.execute(
            select(
                S.environment_id, func.count(),
                func.coalesce(func.sum(case(((V.severity == "Critical") & (F.match_status == "confirmed"), 1), else_=0)), 0),
                func.coalesce(func.sum(case(((V.severity == "High") & (F.match_status == "confirmed"), 1), else_=0)), 0),
            )
            .select_from(F).join(V, V.id == F.vulnerability_id).join(S, S.id == F.server_id)
            .where(*active, F.is_present.is_(True), F.status.in_(OPEN))
            .group_by(S.environment_id)
        )
    }
    environments = []
    for env_id, code, name, env_type, n, n_win, n_lin in env_rows:
        v = vuln_env.get(env_id, (0, 0, 0))
        environments.append({
            "id": env_id, "code": code, "name": name, "env_type": env_type,
            "servers": n, "windows": n_win, "linux": n_lin,
            "vuln_open": v[0], "vuln_critical": v[1], "vuln_high": v[2],
            "link": _link("servers", f_environment=name, **src),
            "vuln_link": _link("findings", f_environment=name, f_status="open,in_progress", f_is_present="true", **src),
        })
    unassigned = count_servers(S.environment_id.is_(None))

    # ---- OS / middleware / database distribution --------------------------------
    os_rows = db.execute(
        select(S.os_family, func.coalesce(S.os_name, "미확인"), func.count()).where(*active)
        .group_by(S.os_family, S.os_name).order_by(func.count().desc())
    ).all()
    os_dist = [{"family": fam, "name": name, "count": n, "link": _link("os_details", q=name, **src)} for fam, name, n in os_rows]

    def product_dist(model, table: str) -> list[dict]:
        label = func.coalesce(model.display_name, model.product)
        rows = db.execute(
            select(label, func.count(), func.count(func.distinct(model.server_id)))
            .select_from(model).join(S, S.id == model.server_id).where(*active)
            .group_by(label).order_by(func.count().desc())
        ).all()
        return [
            {"name": name, "instances": n, "servers": n_srv, "link": _link(table, f_display_name=name, **src)}
            for name, n, n_srv in rows
        ]

    middleware = product_dist(MiddlewareInstance, "middleware")
    databases = product_dist(DatabaseInstance, "databases")

    # ---- agents ---------------------------------------------------------------
    agent_q = select(Agent.health, func.count()).where(Agent.status == "active")
    if real_only:
        agent_q = agent_q.where(Agent.data_source != "sample")
    health = dict(db.execute(agent_q.group_by(Agent.health)).all())
    with_agent = select(Agent.server_id).where(Agent.status == "active", Agent.server_id.is_not(None))
    no_agent = count_servers(S.id.not_in(with_agent))
    agents = {
        "installed": sum(health.values()),
        "online": health.get("online", 0),
        "offline": health.get("offline", 0),
        "never": health.get("never", 0),
        "servers_without_agent": no_agent,
    }

    # ---- vulnerabilities -------------------------------------------------------
    fq = (
        select(V.severity, F.match_status, F.status, func.count(), func.coalesce(func.sum(case((V.is_kev.is_(True), 1), else_=0)), 0))
        .select_from(F).join(V, V.id == F.vulnerability_id).join(S, S.id == F.server_id)
        .where(*active, F.is_present.is_(True))
        .group_by(V.severity, F.match_status, F.status)
    )
    sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0}
    status_counts: dict[str, int] = {}
    total_f = open_f = needs_review = kev_open = 0
    for severity, mstatus, fstatus, n, n_kev in db.execute(fq):
        total_f += n
        status_counts[fstatus] = status_counts.get(fstatus, 0) + n
        if fstatus in OPEN:
            open_f += n
            kev_open += n_kev
            if mstatus == "needs_review":
                needs_review += n
            else:
                sev[severity if severity in sev else "None"] += n
    vulnerable_servers = db.scalar(
        select(func.count(func.distinct(F.server_id))).select_from(F).join(S, S.id == F.server_id)
        .where(*active, F.is_present.is_(True), F.status.in_(OPEN))
    ) or 0
    resolved_30d = db.scalar(
        select(func.count()).select_from(F).join(S, S.id == F.server_id)
        .where(*active, F.status == "resolved", F.resolved_at >= now - timedelta(days=30))
    ) or 0
    open_filters = {"f_status": "open,in_progress", "f_is_present": "true", **src}
    vulns = {
        "total": total_f, "open": open_f, "by_severity": sev, "needs_review": needs_review, "kev_open": kev_open,
        "by_status": status_counts, "vulnerable_servers": vulnerable_servers, "resolved_30d": resolved_30d,
        "cve_count": db.scalar(select(func.count()).select_from(V)) or 0,
        "links": {
            "total": _link("findings", f_is_present="true", **src),
            "open": _link("findings", **open_filters),
            "critical": _link("findings", f_severity="Critical", f_match_status="confirmed", **open_filters),
            "high": _link("findings", f_severity="High", f_match_status="confirmed", **open_filters),
            "medium": _link("findings", f_severity="Medium", f_match_status="confirmed", **open_filters),
            "low": _link("findings", f_severity="Low", f_match_status="confirmed", **open_filters),
            "needs_review": _link("findings", f_match_status="needs_review", **open_filters),
            "kev": _link("findings", f_is_kev="true", **open_filters),
            "vulnerable_servers": _link("vulnerable_assets", **src),
        },
    }

    # ---- EOL ---------------------------------------------------------------------
    eol_counts = dict(
        db.execute(
            select(EolFinding.status, func.count()).select_from(EolFinding).join(S, S.id == EolFinding.server_id)
            .where(*active).group_by(EolFinding.status)
        ).all()
    )

    # ---- changes -----------------------------------------------------------------
    def changes_since(days: int) -> int:
        return db.scalar(
            select(func.count()).select_from(AssetChange).join(S, S.id == AssetChange.server_id)
            .where(*active, AssetChange.detected_at >= now - timedelta(days=days))
        ) or 0

    recent = db.execute(
        select(AssetChange.detected_at, S.id, S.hostname, AssetChange.category, AssetChange.change_type,
               AssetChange.item, AssetChange.field, AssetChange.old_value, AssetChange.new_value, S.data_source)
        .join(S, S.id == AssetChange.server_id).where(*active)
        .order_by(AssetChange.detected_at.desc(), AssetChange.id.desc()).limit(12)
    ).all()
    recent_changes = [
        {"detected_at": d.isoformat() + "Z", "server_id": sid, "hostname": h, "category": c, "change_type": t,
         "item": item, "field": fld, "old_value": (old or "")[:120] or None, "new_value": (new or "")[:120] or None,
         "data_source": ds}
        for d, sid, h, c, t, item, fld, old, new, ds in recent
    ]
    by_category = db.execute(
        select(AssetChange.category, func.count()).select_from(AssetChange).join(S, S.id == AssetChange.server_id)
        .where(*active, AssetChange.detected_at >= now - timedelta(days=7)).group_by(AssetChange.category)
    ).all()

    dh_q = select(func.count()).select_from(DiscoveredHost).where(DiscoveredHost.status == "unmanaged")
    if real_only:
        dh_q = dh_q.where(DiscoveredHost.data_source != "sample")
    unmanaged_hosts = db.scalar(dh_q) or 0

    feeds = {}
    for source in ("nvd", "kev", "kisa", "eol", "match", "cloud"):
        run = db.scalar(select(SyncRun).where(SyncRun.source == source).order_by(SyncRun.id.desc()).limit(1))
        feeds[source] = None if run is None else {
            "status": run.status, "started_at": run.started_at.isoformat() + "Z",
            "finished_at": run.finished_at.isoformat() + "Z" if run.finished_at else None, "message": run.message,
        }

    return {
        "generated_at": now.isoformat() + "Z",
        "real_only": real_only,
        "sample_servers": sample_servers,
        "servers": {
            "total": total, "onprem": onprem, "cloud": cloud, "windows": windows, "linux": linux,
            "unassigned": unassigned, "new_7d": new_7d,
            "links": {
                "total": _link("servers", **src),
                "onprem": _link("servers", f_env_type="onprem", **src),
                "cloud": _link("servers", f_env_type="cloud", **src),
                "windows": _link("servers", f_os_family="windows", **src),
                "linux": _link("servers", f_os_family="linux", **src),
                "new_7d": _link("servers", f_first_seen_at__days=7, sort="first_seen_at", order="desc", **src),
            },
        },
        "environments": environments,
        "os_distribution": os_dist,
        "middleware": middleware,
        "databases": databases,
        "agents": {
            **agents,
            "links": {
                "installed": _link("agents", f_status="active", **src),
                "online": _link("agents", f_health="online", f_status="active", **src),
                "offline": _link("agents", f_health="offline", f_status="active", **src),
                "never": _link("agents", f_health="never", f_status="active", **src),
                "servers_without_agent": _link("servers", f_agent_health="none", **src),
            },
        },
        "vulns": vulns,
        "eol": {
            "eol": eol_counts.get("eol", 0), "eol_soon": eol_counts.get("eol_soon", 0),
            "unknown": eol_counts.get("unknown", 0), "supported": eol_counts.get("supported", 0),
            "links": {"eol": _link("eol", f_status="eol", **src), "eol_soon": _link("eol", f_status="eol_soon", **src)},
        },
        "changes": {
            "last_24h": changes_since(1), "last_7d": changes_since(7),
            "by_category_7d": [{"category": c, "count": n} for c, n in by_category],
            "recent": recent_changes,
            "links": {
                "last_24h": _link("asset_changes", f_detected_at__days=1, **src),
                "last_7d": _link("asset_changes", f_detected_at__days=7, **src),
            },
        },
        "unmanaged_hosts": {"count": unmanaged_hosts, "link": _link("discovered_hosts", f_status="unmanaged", **src)},
        "feeds": feeds,
    }
