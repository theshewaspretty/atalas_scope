"""Administration API: users (RBAC), environments/subnets, settings, agents, enrollment tokens,
cloud accounts, reports, sample data and system information."""
from __future__ import annotations

import ipaddress
import threading
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import __version__
from ..bootstrap import DEFAULT_SETTINGS, get_setting, set_setting
from ..config import get_settings
from ..database import IS_SQLITE, SessionLocal, get_db
from ..deps import require_admin, require_operator, require_viewer
from ..models import (
    Agent,
    CloudAccount,
    EnrollmentToken,
    Environment,
    Server,
    Subnet,
    User,
    utcnow,
)
from ..sample_data import clear_samples, load_samples
from ..security import hash_password, new_enrollment_token, password_policy_error
from ..services import reports, scheduler
from ..services.cloud import PROVIDERS, sync_account
from .inventory import download_headers, iso

router = APIRouter(prefix="/api/v1", tags=["admin"])
settings = get_settings()


# ---- users (RBAC) ------------------------------------------------------------------
class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.\-@]+$")
    password: str = Field(max_length=256)
    full_name: str | None = Field(default=None, max_length=128)
    email: str | None = Field(default=None, max_length=255)
    role: str = Field(pattern="^(admin|operator|viewer)$")


class UserPatch(BaseModel):
    full_name: str | None = Field(default=None, max_length=128)
    email: str | None = Field(default=None, max_length=255)
    role: str | None = Field(default=None, pattern="^(admin|operator|viewer)$")
    is_active: bool | None = None
    new_password: str | None = Field(default=None, max_length=256)


def _active_admins(db: Session) -> int:
    return db.scalar(select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True))) or 0


@router.post("/admin/users")
def create_user(body: UserIn, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.scalar(select(User.id).where(User.username == body.username)):
        raise HTTPException(status.HTTP_409_CONFLICT, "이미 존재하는 아이디입니다.")
    err = password_policy_error(body.password)
    if err:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, err)
    u = User(username=body.username, password_hash=hash_password(body.password), full_name=body.full_name,
             email=body.email, role=body.role, must_change_password=True)
    db.add(u)
    db.commit()
    return {"id": u.id}


@router.patch("/admin/users/{user_id}")
def update_user(user_id: int, body: UserPatch, me: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = db.get(User, user_id)
    if u is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "사용자를 찾을 수 없습니다.")
    fields = body.model_fields_set
    demote = ("role" in fields and body.role != "admin") or ("is_active" in fields and body.is_active is False)
    if u.role == "admin" and u.is_active and demote and _active_admins(db) <= 1:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "마지막 관리자 계정은 비활성화하거나 권한을 낮출 수 없습니다.")
    if "full_name" in fields:
        u.full_name = body.full_name
    if "email" in fields:
        u.email = body.email
    if "role" in fields and body.role:
        u.role = body.role
    if "is_active" in fields and body.is_active is not None:
        u.is_active = body.is_active
    if body.new_password:
        err = password_policy_error(body.new_password)
        if err:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, err)
        u.password_hash = hash_password(body.new_password)
        u.must_change_password = u.id != me.id
    db.commit()
    return {"ok": True}


@router.delete("/admin/users/{user_id}")
def delete_user(user_id: int, me: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = db.get(User, user_id)
    if u is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "사용자를 찾을 수 없습니다.")
    if u.id == me.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "본인 계정은 삭제할 수 없습니다.")
    if u.role == "admin" and u.is_active and _active_admins(db) <= 1:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "마지막 관리자 계정은 삭제할 수 없습니다.")
    db.delete(u)
    db.commit()
    return {"ok": True}


# ---- environments / subnets -----------------------------------------------------------
def _cidr(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"CIDR 형식이 올바르지 않습니다: {value}") from None


class EnvIn(BaseModel):
    code: str = Field(min_length=1, max_length=32, pattern=r"^[a-z0-9_\-]+$")
    name: str = Field(min_length=1, max_length=128)
    env_type: str = Field(pattern="^(onprem|cloud)$")
    provider: str | None = Field(default=None, max_length=32)
    region: str | None = Field(default=None, max_length=64)
    cloud_vpc_id: str | None = Field(default=None, max_length=128)
    cidr: str | None = Field(default=None, max_length=64)
    description: str | None = Field(default=None, max_length=1000)
    sort_order: int = 100


@router.post("/admin/environments")
def create_env(body: EnvIn, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.scalar(select(Environment.id).where(Environment.code == body.code)):
        raise HTTPException(status.HTTP_409_CONFLICT, "이미 존재하는 환경 코드입니다.")
    data = body.model_dump()
    data["cidr"] = _cidr(data["cidr"])
    e = Environment(**{k: (v if v != "" else None) for k, v in data.items()})
    db.add(e)
    db.commit()
    return {"id": e.id}


@router.put("/admin/environments/{env_id}")
def update_env(env_id: int, body: EnvIn, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    e = db.get(Environment, env_id)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "환경을 찾을 수 없습니다.")
    other = db.scalar(select(Environment.id).where(Environment.code == body.code, Environment.id != env_id))
    if other:
        raise HTTPException(status.HTTP_409_CONFLICT, "이미 존재하는 환경 코드입니다.")
    data = body.model_dump()
    data["cidr"] = _cidr(data["cidr"])
    for k, v in data.items():
        setattr(e, k, v if v != "" else None)
    db.commit()
    return {"ok": True}


@router.delete("/admin/environments/{env_id}")
def delete_env(env_id: int, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    e = db.get(Environment, env_id)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "환경을 찾을 수 없습니다.")
    n = db.scalar(select(func.count()).select_from(Server).where(Server.environment_id == env_id)) or 0
    if n:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"이 환경에 서버 {n}대가 있어 삭제할 수 없습니다.")
    db.delete(e)
    db.commit()
    return {"ok": True}


class SubnetIn(BaseModel):
    environment_id: int
    name: str = Field(min_length=1, max_length=128)
    cidr: str = Field(min_length=1, max_length=64)
    zone: str | None = Field(default=None, max_length=64)


def _reassign_subnets(db: Session, env_id: int) -> None:
    """Re-evaluates subnet placement (longest prefix) for servers of one environment."""
    nets = []
    for sn in db.scalars(select(Subnet).where(Subnet.environment_id == env_id)):
        try:
            nets.append((ipaddress.ip_network(sn.cidr, strict=False), sn.id))
        except ValueError:
            continue
    for s in db.scalars(select(Server).where(Server.environment_id == env_id, Server.primary_ip.is_not(None))):
        try:
            addr = ipaddress.ip_address(s.primary_ip)
        except ValueError:
            continue
        best = max((n for n in nets if n[0].version == addr.version and addr in n[0]), key=lambda n: n[0].prefixlen, default=None)
        if best is not None:
            s.subnet_id = best[1]


@router.post("/admin/subnets")
def create_subnet(body: SubnetIn, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.get(Environment, body.environment_id) is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "환경을 찾을 수 없습니다.")
    cidr = _cidr(body.cidr)
    if db.scalar(select(Subnet.id).where(Subnet.environment_id == body.environment_id, Subnet.cidr == cidr)):
        raise HTTPException(status.HTTP_409_CONFLICT, "이미 등록된 서브넷입니다.")
    sn = Subnet(environment_id=body.environment_id, name=body.name, cidr=cidr, zone=body.zone or None, data_source="manual")
    db.add(sn)
    db.flush()
    _reassign_subnets(db, body.environment_id)
    db.commit()
    return {"id": sn.id}


@router.put("/admin/subnets/{subnet_id}")
def update_subnet(subnet_id: int, body: SubnetIn, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    sn = db.get(Subnet, subnet_id)
    if sn is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "서브넷을 찾을 수 없습니다.")
    sn.name, sn.zone = body.name, body.zone or None
    db.commit()
    return {"ok": True}


@router.delete("/admin/subnets/{subnet_id}")
def delete_subnet(subnet_id: int, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    sn = db.get(Subnet, subnet_id)
    if sn is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "서브넷을 찾을 수 없습니다.")
    env_id = sn.environment_id
    for s in db.scalars(select(Server).where(Server.subnet_id == subnet_id)):
        s.subnet_id = None
    db.delete(sn)
    db.flush()
    _reassign_subnets(db, env_id)
    db.commit()
    return {"ok": True}


# ---- settings -------------------------------------------------------------------------
class SettingsIn(BaseModel):
    unbounded_match_policy: str | None = Field(default=None, pattern="^(needs_review|ignore)$")
    schedule: dict[str, float] | None = None
    kisa_detail_fetch_limit: int | None = Field(default=None, ge=0, le=200)
    audit_retention_days: int | None = Field(default=None, ge=30, le=3650)


@router.get("/admin/settings")
def read_settings(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    return {k: get_setting(db, k) for k in DEFAULT_SETTINGS}


@router.put("/admin/settings")
def write_settings(body: SettingsIn, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    data = body.model_dump(exclude_none=True)
    if "schedule" in data:
        allowed = DEFAULT_SETTINGS["schedule"].keys()
        merged = {**DEFAULT_SETTINGS["schedule"], **(get_setting(db, "schedule") or {})}
        for k, v in data["schedule"].items():
            if k not in allowed or v < 0 or v > 24 * 365:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, f"잘못된 주기 설정: {k}")
            merged[k] = v
        data["schedule"] = merged
    for k, v in data.items():
        set_setting(db, k, v)
    db.commit()
    return {k: get_setting(db, k) for k in DEFAULT_SETTINGS}


# ---- enrollment tokens / agents ---------------------------------------------------------
class TokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    environment_id: int | None = None
    expires_in_hours: int | None = Field(default=72, ge=1, le=24 * 365)
    max_uses: int | None = Field(default=None, ge=1, le=100000)


@router.get("/agents/tokens")
def list_tokens(_: User = Depends(require_operator), db: Session = Depends(get_db)):
    envs = dict(db.execute(select(Environment.id, Environment.name)).all())
    now = utcnow()
    return [
        {"id": t.id, "name": t.name, "token_prefix": t.token_prefix + "…", "environment_id": t.environment_id,
         "environment": envs.get(t.environment_id), "expires_at": iso(t.expires_at), "max_uses": t.max_uses,
         "used_count": t.used_count, "revoked": t.revoked, "created_by": t.created_by, "created_at": iso(t.created_at),
         "usable": not t.revoked and (t.expires_at is None or t.expires_at > now)
         and (t.max_uses is None or t.used_count < t.max_uses)}
        for t in db.scalars(select(EnrollmentToken).order_by(EnrollmentToken.id.desc()))
    ]


@router.post("/agents/tokens")
def create_token(body: TokenIn, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    if body.environment_id is not None and db.get(Environment, body.environment_id) is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "환경을 찾을 수 없습니다.")
    plain, digest, prefix = new_enrollment_token()
    t = EnrollmentToken(
        name=body.name, token_hash=digest, token_prefix=prefix, environment_id=body.environment_id,
        expires_at=utcnow() + timedelta(hours=body.expires_in_hours) if body.expires_in_hours else None,
        max_uses=body.max_uses, created_by=user.username,
    )
    db.add(t)
    db.commit()
    # the plaintext token is returned exactly once; only its SHA-256 hash is stored
    return {"id": t.id, "token": plain, "expires_at": iso(t.expires_at)}


@router.delete("/agents/tokens/{token_id}")
def revoke_token(token_id: int, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    t = db.get(EnrollmentToken, token_id)
    if t is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "토큰을 찾을 수 없습니다.")
    t.revoked = True
    db.commit()
    return {"ok": True}


class AgentPatch(BaseModel):
    collect_interval_sec: int = Field(ge=300, le=7 * 86400)


@router.patch("/agents/{agent_id}")
def patch_agent(agent_id: int, body: AgentPatch, _: User = Depends(require_operator), db: Session = Depends(get_db)):
    a = db.get(Agent, agent_id)
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Agent를 찾을 수 없습니다.")
    a.collect_interval_sec = body.collect_interval_sec
    db.commit()
    return {"ok": True}


@router.post("/agents/{agent_id}/revoke")
def revoke_agent(agent_id: int, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Revokes the agent credential. Its requests are rejected from now on; collected inventory is kept."""
    a = db.get(Agent, agent_id)
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Agent를 찾을 수 없습니다.")
    a.status, a.health = "revoked", "revoked"
    db.commit()
    return {"ok": True}


# ---- cloud accounts ---------------------------------------------------------------------
class CloudAccountIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    provider: str = Field(default="aws")
    auth_mode: str = Field(default="default", pattern="^(default|profile)$")
    profile_name: str | None = Field(default=None, max_length=128, pattern=r"^[\w.\-]*$")
    regions: list[str] = Field(min_length=1, max_length=30)
    enabled: bool = True


def _account_out(a: CloudAccount) -> dict:
    return {"id": a.id, "name": a.name, "provider": a.provider, "auth_mode": a.auth_mode, "profile_name": a.profile_name,
            "regions": a.regions, "enabled": a.enabled, "last_sync_at": iso(a.last_sync_at), "last_status": a.last_status}


@router.get("/cloud/accounts")
def list_accounts(_: User = Depends(require_operator), db: Session = Depends(get_db)):
    return [_account_out(a) for a in db.scalars(select(CloudAccount).order_by(CloudAccount.name))]


@router.post("/cloud/accounts")
def create_account(body: CloudAccountIn, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    if body.provider not in PROVIDERS:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"지원 provider: {', '.join(PROVIDERS)}")
    if db.scalar(select(CloudAccount.id).where(CloudAccount.name == body.name)):
        raise HTTPException(status.HTTP_409_CONFLICT, "이미 존재하는 계정 이름입니다.")
    if body.auth_mode == "profile" and not body.profile_name:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "profile 방식에는 프로파일 이름이 필요합니다.")
    a = CloudAccount(**body.model_dump())
    db.add(a)
    db.commit()
    return _account_out(a)


@router.delete("/cloud/accounts/{account_id}")
def delete_account(account_id: int, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    a = db.get(CloudAccount, account_id)
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "계정을 찾을 수 없습니다.")
    db.delete(a)
    db.commit()
    return {"ok": True}


@router.post("/cloud/accounts/{account_id}/sync")
def sync_cloud(account_id: int, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.get(CloudAccount, account_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "계정을 찾을 수 없습니다.")

    def job():
        with SessionLocal() as session:
            sync_account(session, account_id, user.username)

    threading.Thread(target=job, name="cloud-sync", daemon=True).start()
    return {"status": "running"}


# ---- reports ---------------------------------------------------------------------------
@router.get("/reports")
def report_list(_: User = Depends(require_viewer)):
    return reports.list_reports()


@router.get("/reports/{report_id}/download")
def report_download(report_id: str, format: str = "xlsx", real_only: bool = False,
                    user: User = Depends(require_viewer), db: Session = Depends(get_db)):
    if format not in ("xlsx", "pdf"):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "format은 xlsx 또는 pdf 입니다.")
    try:
        data, filename, media = reports.generate(db, report_id, format, user.username, real_only)
    except KeyError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "존재하지 않는 리포트입니다.") from None
    return Response(data, media_type=media, headers=download_headers(filename))


# ---- sample data / system info ------------------------------------------------------------
@router.post("/admin/sample-data")
def sample_load(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Loads test fixtures. Every row is tagged data_source='sample' and labelled SAMPLE in the UI."""
    return load_samples(db)


@router.delete("/admin/sample-data")
def sample_clear(_: User = Depends(require_admin), db: Session = Depends(get_db)):
    return clear_samples(db)


@router.get("/system/info")
def system_info(_: User = Depends(require_viewer), db: Session = Depends(get_db)):
    def n(model, *conds):
        return db.scalar(select(func.count()).select_from(model).where(*conds)) or 0

    return {
        "version": __version__,
        "database": "SQLite" if IS_SQLITE else "PostgreSQL",
        "scheduler": scheduler.status(),
        "require_https_for_agents": settings.require_https_for_agents,
        "nvd_api_key_configured": bool(settings.nvd_api_key),
        "agent_default_interval_sec": settings.agent_default_interval_sec,
        "servers": {"real": n(Server, Server.data_source != "sample", Server.is_active.is_(True)),
                    "sample": n(Server, Server.data_source == "sample")},
        "agents": {"real": n(Agent, Agent.data_source != "sample", Agent.status == "active")},
        "server_time": iso(utcnow()),
    }
