"""Agent registry helpers: health evaluation and agent -> server binding."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Agent, Server, utcnow

settings = get_settings()


def offline_threshold_sec(agent: Agent) -> float:
    if agent.heartbeat_sec:
        return agent.heartbeat_sec * 3 + 60
    return agent.collect_interval_sec * settings.agent_offline_factor + 120


def refresh_agent_health(db: Session) -> int:
    """Recomputes online/offline from the last contact time. Sample agents keep their fixture state."""
    now = utcnow()
    changed = 0
    for a in db.scalars(select(Agent).where(Agent.data_source != "sample")):
        if a.status != "active":
            new = "revoked"
        elif a.last_seen_at is None:
            new = "never"
        else:
            new = "online" if (now - a.last_seen_at).total_seconds() <= offline_threshold_sec(a) else "offline"
        if a.health != new:
            a.health = new
            changed += 1
    db.commit()
    return changed


def resolve_server(db: Session, agent: Agent, payload: dict) -> Server:
    """Binds an agent to its server record (created on the first inventory)."""
    if agent.server_id:
        server = db.get(Server, agent.server_id)
        if server is not None:
            return server
    system = payload.get("system") if isinstance(payload.get("system"), dict) else {}
    hostname = str(system.get("hostname") or agent.hostname or "unknown")[:255]
    asset_key = str(payload.get("asset_key") or "").strip()[:100] or f"agent:{agent.agent_uid}"
    server = db.scalar(select(Server).where(Server.asset_key == asset_key))
    if server is not None and server.data_source == "sample":
        server = None
        asset_key = f"{asset_key}#{agent.agent_uid[:8]}"
    if server is not None:
        others = db.scalars(
            select(Agent).where(Agent.server_id == server.id, Agent.id != agent.id, Agent.status == "active")
        ).all()
        if any(o.health == "online" for o in others):
            # two live agents report the same machine identity -> cloned VM image
            asset_key = f"{asset_key}#{agent.agent_uid[:8]}"
            agent.last_error = "동일한 machine-id를 가진 다른 Agent가 동작 중입니다(복제 VM 의심). 별도 자산으로 등록했습니다."
            server = None
        else:
            for o in others:  # re-installed agent supersedes the previous registration
                o.status, o.health = "revoked", "revoked"
    if server is None:
        server = Server(asset_key=asset_key, hostname=hostname, environment_id=agent.environment_id, data_source="agent")
        db.add(server)
        db.flush()
    elif server.data_source != "agent":
        server.data_source = "agent"
    agent.server_id = server.id
    return server
