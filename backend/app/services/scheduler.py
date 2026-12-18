"""Data collection scheduler (in-process APScheduler).

* every minute  : agent health (online/offline) refresh
* every 10 min  : starts feed / cloud syncs that are due (intervals come from settings,
                  so changes in System Settings apply without a restart)
* daily         : housekeeping (stale socket links, old audit logs)

A single backend process is assumed. When scaling out to several API workers,
run the scheduler in one dedicated process (``INFRA_SCHEDULER_ENABLED=false`` on the others).
"""
from __future__ import annotations

import logging
from datetime import timedelta

from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import delete, select

from ..bootstrap import get_setting
from ..database import SessionLocal
from ..models import AuditLog, CloudAccount, Server, SyncRun, utcnow
from . import vuln_sync
from .agents import refresh_agent_health
from .cloud import sync_account
from .topology import prune_stale_links

log = logging.getLogger("infra.scheduler")
_scheduler: BackgroundScheduler | None = None
_FEED_KEYS = {"nvd": "nvd_hours", "kev": "kev_hours", "kisa": "kisa_hours", "eol": "eol_hours"}


def _health_job() -> None:
    try:
        with SessionLocal() as db:
            refresh_agent_health(db)
    except Exception:
        log.exception("agent health refresh failed")


def _due(db, source: str, hours: float) -> bool:
    if not hours or hours <= 0:
        return False
    last = db.scalar(select(SyncRun).where(SyncRun.source == source).order_by(SyncRun.id.desc()).limit(1))
    if last is None:
        return True
    if last.status == "running":
        # a run interrupted by a restart must not block the schedule forever
        return utcnow() - last.started_at > timedelta(hours=6)
    if last.status == "failed":
        # retry a failed sync after an hour instead of waiting for the whole period
        return utcnow() - last.started_at >= timedelta(hours=min(hours, 1.0))
    return utcnow() - last.started_at >= timedelta(hours=hours)


def _feeds_job() -> None:
    try:
        with SessionLocal() as db:
            schedule = get_setting(db, "schedule", {}) or {}
            has_servers = db.scalar(select(Server.id).limit(1)) is not None
            due = [s for s, key in _FEED_KEYS.items() if _due(db, s, float(schedule.get(key) or 0))]
            cloud_due = _due(db, "cloud", float(schedule.get("cloud_hours") or 0))
            accounts = db.scalars(select(CloudAccount.id).where(CloudAccount.enabled.is_(True))).all() if cloud_due else []
        for source in due:
            if source == "nvd" and not has_servers:
                continue  # NVD is synced per product in use; nothing to do without inventory
            vuln_sync.start_sync(source, "scheduler")
        for account_id in accounts:
            with SessionLocal() as db:
                sync_account(db, account_id, "scheduler")
    except Exception:
        log.exception("scheduled sync failed")


def _housekeeping_job() -> None:
    try:
        with SessionLocal() as db:
            removed = prune_stale_links(db)
            days = int(get_setting(db, "audit_retention_days", 365) or 365)
            db.execute(delete(AuditLog).where(AuditLog.ts < utcnow() - timedelta(days=days)))
            db.commit()
            log.info("housekeeping: %s stale links removed", removed)
    except Exception:
        log.exception("housekeeping failed")


def start() -> None:
    global _scheduler
    if _scheduler is not None:
        return
    sch = BackgroundScheduler(timezone="UTC", job_defaults={"coalesce": True, "max_instances": 1, "misfire_grace_time": 300})
    sch.add_job(_health_job, "interval", seconds=60, id="agent_health")
    sch.add_job(_feeds_job, "interval", minutes=10, id="feeds", next_run_time=utcnow() + timedelta(seconds=45))
    sch.add_job(_housekeeping_job, "interval", hours=24, id="housekeeping", next_run_time=utcnow() + timedelta(minutes=5))
    sch.start()
    _scheduler = sch
    log.info("scheduler started")


def stop() -> None:
    global _scheduler
    if _scheduler is not None:
        _scheduler.shutdown(wait=False)
        _scheduler = None


def status() -> dict:
    if _scheduler is None:
        return {"running": False, "jobs": []}
    return {
        "running": True,
        "jobs": [
            {"id": j.id, "next_run_time": j.next_run_time.isoformat() if j.next_run_time else None}
            for j in _scheduler.get_jobs()
        ],
    }
