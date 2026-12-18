"""First-start initialisation: schema, default environments, admin, catalog."""
from __future__ import annotations

import logging
import secrets

from sqlalchemy import select

from .catalog import DEFAULT_CATALOG
from .config import DATA_DIR, get_settings
from .database import Base, SessionLocal, engine
from .models import Environment, ProductCatalog, Setting, SyncRun, User, utcnow
from .security import hash_password

log = logging.getLogger("infra.bootstrap")
settings = get_settings()

DEFAULT_ENVIRONMENTS = [
    ("onprem", "On-Premises", "onprem", 10),
    ("vpc1", "Cloud VPC 1", "cloud", 20),
    ("vpc2", "Cloud VPC 2", "cloud", 30),
    ("vpc3", "Cloud VPC 3", "cloud", 40),
    ("vpc4", "Cloud VPC 4", "cloud", 50),
]

DEFAULT_SETTINGS = {
    # needs_review | ignore : how to treat CPE matches without any version bound
    "unbounded_match_policy": "needs_review",
    "schedule": {
        "nvd_hours": 24,
        "kev_hours": 12,
        "kisa_hours": 6,
        "eol_hours": 168,
        "cloud_hours": 6,
    },
    "kisa_detail_fetch_limit": 30,
    "audit_retention_days": 365,
}


def init_db() -> None:
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        if not db.scalar(select(Environment.id).limit(1)):
            for code, name, env_type, order in DEFAULT_ENVIRONMENTS:
                db.add(Environment(code=code, name=name, env_type=env_type, sort_order=order))

        existing = set(db.scalars(select(ProductCatalog.product_key)))
        for row in DEFAULT_CATALOG:
            if row["product_key"] not in existing:
                db.add(ProductCatalog(**row, is_builtin=True))

        for key, value in DEFAULT_SETTINGS.items():
            if db.get(Setting, key) is None:
                db.add(Setting(key=key, value=value))

        if not db.scalar(select(User.id).limit(1)):
            password = settings.initial_admin_password
            generated = not password
            if generated:
                password = secrets.token_urlsafe(12) + "!9a"
                pw_file = DATA_DIR / "initial_admin_password.txt"
                pw_file.write_text(
                    f"username: {settings.initial_admin_username}\npassword: {password}\n"
                    "최초 로그인 후 반드시 변경하고 이 파일을 삭제하세요.\n",
                    encoding="utf-8",
                )
                log.warning("Initial admin password written to %s", pw_file)
            db.add(
                User(
                    username=settings.initial_admin_username,
                    password_hash=hash_password(password),
                    full_name="Administrator",
                    role="admin",
                    must_change_password=generated,
                )
            )

        # sync jobs run inside this process: anything still "running" at start-up was cut off by a restart
        for run in db.scalars(select(SyncRun).where(SyncRun.status == "running")):
            run.status = "failed"
            run.finished_at = utcnow()
            run.message = "서버 재시작으로 중단됨"
        db.commit()


def get_setting(db, key: str, default=None):
    row = db.get(Setting, key)
    if row is None:
        return DEFAULT_SETTINGS.get(key, default)
    return row.value


def set_setting(db, key: str, value) -> None:
    row = db.get(Setting, key)
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value
