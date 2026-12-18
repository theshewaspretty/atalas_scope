"""Vulnerability management API: CVE detail, remediation workflow, feed sync, manual import, mappings."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import require_admin, require_operator, require_viewer
from ..models import (
    Advisory,
    AssetFinding,
    FindingHistory,
    KevEntry,
    ProductCatalog,
    Server,
    SyncRun,
    User,
    Vulnerability,
    utcnow,
)
from ..services import vuln_sync
from ..services.vuln_match import coverage

router = APIRouter(prefix="/api/v1/vulns", tags=["vulnerabilities"])
FINDING_STATUSES = ("open", "in_progress", "resolved", "accepted_risk", "false_positive")
MAX_UPLOAD = 100 * 1024 * 1024


def iso(dt):
    return dt.isoformat(timespec="seconds") + "Z" if dt else None


# ---- CVE detail -----------------------------------------------------------------
@router.get("/cves/{cve_id}")
def cve_detail(cve_id: str, _: User = Depends(require_viewer), db: Session = Depends(get_db)):
    v = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve_id.upper()))
    if v is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "CVE 정보를 찾을 수 없습니다.")
    kev = db.get(KevEntry, v.cve_id)
    advisories = [
        {"id": a.id, "source": a.source, "advisory_id": a.advisory_id, "title": a.title, "url": a.url,
         "published_at": iso(a.published_at)}
        for a in db.scalars(select(Advisory).where(Advisory.cve_ids.is_not(None)).order_by(Advisory.published_at.desc()))
        if v.cve_id in (a.cve_ids or [])
    ]
    findings = [
        {"id": f.id, "server_id": f.server_id, "hostname": host, "primary_ip": ip, "component_type": f.component_type,
         "component_name": f.component_name, "component_version": f.component_version,
         "match_status": f.match_status, "match_reason": f.match_reason, "affected_range": f.affected_range,
         "fixed_version": f.fixed_version, "status": f.status, "assignee": f.assignee, "due_date": f.due_date,
         "is_present": f.is_present, "data_source": f.data_source}
        for f, host, ip in db.execute(
            select(AssetFinding, Server.hostname, Server.primary_ip)
            .join(Server, Server.id == AssetFinding.server_id)
            .where(AssetFinding.vulnerability_id == v.id)
            .order_by(AssetFinding.is_present.desc(), Server.hostname)
        )
    ]
    fixed = sorted({a.version_end_excl for a in v.affects if a.version_end_excl})
    return {
        "cve_id": v.cve_id, "title": v.title, "description": v.description, "severity": v.severity,
        "cvss_version": v.cvss_version, "cvss_score": v.cvss_score, "cvss_vector": v.cvss_vector,
        "attack_vector": v.attack_vector, "attack_complexity": v.attack_complexity,
        "privileges_required": v.privileges_required, "user_interaction": v.user_interaction,
        "cwe_ids": v.cwe_ids, "references": v.references, "published_at": iso(v.published_at),
        "modified_at": iso(v.modified_at), "vuln_status": v.vuln_status, "is_kev": v.is_kev, "source": v.source,
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{v.cve_id}",
        "kev": None if kev is None else {
            "name": kev.name, "date_added": kev.date_added, "due_date": kev.due_date,
            "required_action": kev.required_action, "ransomware_use": kev.ransomware_use, "notes": kev.notes,
        },
        "affects": [
            {"vendor": a.cpe_vendor, "product": a.cpe_product, "version_exact": a.version_exact,
             "version_update": a.version_update, "start_incl": a.version_start_incl, "start_excl": a.version_start_excl,
             "end_incl": a.version_end_incl, "end_excl": a.version_end_excl, "conditional": a.conditional,
             "condition_note": a.condition_note}
            for a in v.affects[:300]
        ],
        "fixed_versions": fixed[:50],
        "advisories": advisories,
        "findings": findings,
    }


# ---- remediation workflow ----------------------------------------------------------
class FindingPatch(BaseModel):
    status: str | None = Field(default=None)
    assignee: str | None = Field(default=None, max_length=128)
    due_date: str | None = Field(default=None, pattern=r"^(\d{4}-\d{2}-\d{2})?$")
    note: str | None = Field(default=None, max_length=4000)


class BulkPatch(FindingPatch):
    ids: list[int] = Field(min_length=1, max_length=5000)


def _apply(db: Session, f: AssetFinding, body: FindingPatch, actor: str) -> None:
    fields = body.model_fields_set
    old_status = f.status
    if "status" in fields and body.status:
        if body.status not in FINDING_STATUSES:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, f"허용되지 않는 상태: {body.status}")
        if body.status in ("accepted_risk", "false_positive") and not (body.note or f.note):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "위험 수용/오탐 처리에는 사유(메모)가 필요합니다.")
        f.status = body.status
        f.resolved_at = utcnow() if body.status == "resolved" else None
    if "assignee" in fields:
        f.assignee = body.assignee or None
    if "due_date" in fields:
        f.due_date = body.due_date or None
    if "note" in fields:
        f.note = body.note or None
    db.add(FindingHistory(
        finding_id=f.id, actor=actor, from_status=old_status, to_status=f.status, assignee=f.assignee,
        note=body.note if "note" in fields else None,
    ))


@router.patch("/findings/{finding_id}")
def patch_finding(finding_id: int, body: FindingPatch, user: User = Depends(require_operator),
                  db: Session = Depends(get_db)):
    f = db.get(AssetFinding, finding_id)
    if f is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "취약점 항목을 찾을 수 없습니다.")
    _apply(db, f, body, user.username)
    db.commit()
    return {"ok": True, "status": f.status}


@router.post("/findings/bulk")
def bulk_patch(body: BulkPatch, user: User = Depends(require_operator), db: Session = Depends(get_db)):
    rows = db.scalars(select(AssetFinding).where(AssetFinding.id.in_(body.ids))).all()
    for f in rows:
        _apply(db, f, body, user.username)
    db.commit()
    return {"ok": True, "updated": len(rows)}


@router.get("/findings/{finding_id}")
def finding_detail(finding_id: int, _: User = Depends(require_viewer), db: Session = Depends(get_db)):
    row = db.execute(
        select(AssetFinding, Vulnerability, Server.hostname)
        .join(Vulnerability, Vulnerability.id == AssetFinding.vulnerability_id)
        .join(Server, Server.id == AssetFinding.server_id)
        .where(AssetFinding.id == finding_id)
    ).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "취약점 항목을 찾을 수 없습니다.")
    f, v, hostname = row
    history = db.scalars(select(FindingHistory).where(FindingHistory.finding_id == f.id).order_by(FindingHistory.id.desc())).all()
    return {
        "id": f.id, "server_id": f.server_id, "hostname": hostname, "cve_id": v.cve_id, "title": v.title,
        "description": v.description, "severity": v.severity, "cvss_score": v.cvss_score, "cvss_vector": v.cvss_vector,
        "attack_vector": v.attack_vector, "attack_complexity": v.attack_complexity,
        "privileges_required": v.privileges_required, "user_interaction": v.user_interaction, "is_kev": v.is_kev,
        "component_type": f.component_type, "component_name": f.component_name,
        "component_version": f.component_version, "match_status": f.match_status, "match_reason": f.match_reason,
        "affected_range": f.affected_range, "fixed_version": f.fixed_version, "status": f.status,
        "assignee": f.assignee, "due_date": f.due_date, "resolved_at": iso(f.resolved_at), "note": f.note,
        "is_present": f.is_present, "first_detected_at": iso(f.first_detected_at),
        "last_detected_at": iso(f.last_detected_at), "data_source": f.data_source,
        "references": (v.references or [])[:10], "nvd_url": f"https://nvd.nist.gov/vuln/detail/{v.cve_id}",
        "history": [
            {"ts": iso(h.ts), "actor": h.actor, "from_status": h.from_status, "to_status": h.to_status,
             "assignee": h.assignee, "note": h.note}
            for h in history
        ],
    }


# ---- feeds --------------------------------------------------------------------------
class SyncIn(BaseModel):
    full: bool = False
    product_keys: list[str] | None = None


@router.post("/sync/{source}")
def trigger_sync(source: str, body: SyncIn | None = None, user: User = Depends(require_operator)):
    if source not in vuln_sync.SOURCES:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "알 수 없는 동기화 대상입니다.")
    body = body or SyncIn()
    run_id, msg = vuln_sync.start_sync(source, user.username, full=body.full, product_keys=body.product_keys, actor=user.username)
    if run_id is None:
        raise HTTPException(status.HTTP_409_CONFLICT, msg)
    return {"run_id": run_id, "status": "running"}


@router.get("/sync/status")
def sync_status(_: User = Depends(require_viewer), db: Session = Depends(get_db)):
    out = {}
    for source in (*vuln_sync.SOURCES, "upload", "cloud"):
        run = db.scalar(select(SyncRun).where(SyncRun.source == source).order_by(SyncRun.id.desc()).limit(1))
        ok = db.scalar(
            select(SyncRun).where(SyncRun.source == source, SyncRun.status.in_(("success", "partial")))
            .order_by(SyncRun.id.desc()).limit(1)
        )
        out[source] = {
            "last": None if run is None else {
                "id": run.id, "status": run.status, "started_at": iso(run.started_at), "finished_at": iso(run.finished_at),
                "items_fetched": run.items_fetched, "items_changed": run.items_changed, "message": run.message,
                "triggered_by": run.triggered_by,
            },
            "last_success_at": iso(ok.finished_at) if ok else None,
        }
    counts = {
        "cves": db.scalar(select(func.count()).select_from(Vulnerability)) or 0,
        "cves_manual": db.scalar(select(func.count()).select_from(Vulnerability).where(Vulnerability.source == "manual")) or 0,
        "cves_sample": db.scalar(select(func.count()).select_from(Vulnerability).where(Vulnerability.source == "sample")) or 0,
        "kev": db.scalar(select(func.count()).select_from(KevEntry)) or 0,
        "advisories": db.scalar(select(func.count()).select_from(Advisory)) or 0,
    }
    return {"sources": out, "counts": counts}


@router.post("/import")
async def import_file(kind: str = Form(...), file: UploadFile = File(...), user: User = Depends(require_operator),
                      db: Session = Depends(get_db)):
    """Manual upload for sites without outbound API access (NVD JSON, CVE CSV, advisory CSV)."""
    if kind not in ("nvd_json", "cve_csv", "advisory_csv"):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "kind는 nvd_json | cve_csv | advisory_csv 중 하나여야 합니다.")
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "파일이 너무 큽니다(최대 100MB).")
    run = SyncRun(source="upload", triggered_by=user.username)
    db.add(run)
    db.commit()
    try:
        if kind == "nvd_json":
            n = vuln_sync.import_nvd_json(db, json.loads(data.decode("utf-8-sig")))
        else:
            text = data.decode("utf-8-sig", errors="replace")
            n = vuln_sync.import_cve_csv(db, text) if kind == "cve_csv" else vuln_sync.import_advisory_csv(db, text)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        db.rollback()
        run = db.get(SyncRun, run.id)
        run.status, run.finished_at, run.message = "failed", utcnow(), f"{kind}: {type(exc).__name__}: {str(exc)[:300]}"
        db.commit()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"파일을 해석할 수 없습니다: {type(exc).__name__}") from None
    run = db.get(SyncRun, run.id)
    run.status, run.finished_at, run.items_fetched, run.items_changed = "success", utcnow(), n, n
    run.message = f"{kind} 업로드({file.filename}): {n}건 반영"
    db.commit()
    rematch = None
    if kind != "advisory_csv" and n:
        rematch, _ = vuln_sync.start_sync("match", user.username, actor=user.username)
    return {"imported": n, "rematch_run_id": rematch}


# ---- matching coverage and product <-> CPE mappings -----------------------------------
@router.get("/coverage")
def match_coverage(_: User = Depends(require_viewer), db: Session = Depends(get_db)):
    return coverage(db)


def _catalog_out(e: ProductCatalog) -> dict:
    return {
        "id": e.id, "kind": e.kind, "product_key": e.product_key, "display_name": e.display_name,
        "aliases": e.aliases, "cpe_part": e.cpe_part, "cpe_vendor": e.cpe_vendor, "cpe_product": e.cpe_product,
        "cpe_alt": e.cpe_alt, "cpe_version_tag": e.cpe_version_tag, "eol_slug": e.eol_slug, "nvd_sync": e.nvd_sync,
        "note": e.note, "is_builtin": e.is_builtin, "last_synced_at": iso(e.last_synced_at),
        "last_sync_total": e.last_sync_total,
    }


@router.get("/catalog")
def catalog_list(_: User = Depends(require_viewer), db: Session = Depends(get_db)):
    return [_catalog_out(e) for e in db.scalars(select(ProductCatalog).order_by(ProductCatalog.kind, ProductCatalog.display_name))]


class CatalogIn(BaseModel):
    kind: str = Field(pattern="^(os|middleware|database|package)$")
    product_key: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_.\-]+$")
    display_name: str = Field(min_length=1, max_length=128)
    aliases: list[str] | None = None
    cpe_part: str | None = Field(default="a", pattern="^[aoh]$")
    cpe_vendor: str | None = Field(default=None, max_length=128, pattern=r"^[a-z0-9_.\-]*$")
    cpe_product: str | None = Field(default=None, max_length=128, pattern=r"^[a-z0-9_.\-]*$")
    cpe_alt: list[list[str]] | None = None
    eol_slug: str | None = Field(default=None, max_length=64, pattern=r"^[a-z0-9\-]*$")
    nvd_sync: bool = True
    note: str | None = Field(default=None, max_length=1000)


@router.post("/catalog")
def catalog_create(body: CatalogIn, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.scalar(select(ProductCatalog).where(ProductCatalog.product_key == body.product_key)):
        raise HTTPException(status.HTTP_409_CONFLICT, "이미 존재하는 제품 키입니다.")
    e = ProductCatalog(**body.model_dump(), is_builtin=False)
    e.cpe_vendor, e.cpe_product, e.eol_slug = e.cpe_vendor or None, e.cpe_product or None, e.eol_slug or None
    db.add(e)
    db.commit()
    return _catalog_out(e)


@router.put("/catalog/{entry_id}")
def catalog_update(entry_id: int, body: CatalogIn, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    e = db.get(ProductCatalog, entry_id)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "매핑을 찾을 수 없습니다.")
    data = body.model_dump()
    data.pop("product_key")  # the key links inventory rows and is immutable
    cpe_changed = (data["cpe_vendor"] or None, data["cpe_product"] or None, data["cpe_alt"]) != (e.cpe_vendor, e.cpe_product, e.cpe_alt)
    for k, v in data.items():
        setattr(e, k, v if v != "" else None)
    if cpe_changed:
        e.last_synced_at, e.last_sync_total = None, None  # forces a full NVD sync for the new identifier
    db.commit()
    return _catalog_out(e)


@router.delete("/catalog/{entry_id}")
def catalog_delete(entry_id: int, _: User = Depends(require_admin), db: Session = Depends(get_db)):
    e = db.get(ProductCatalog, entry_id)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "매핑을 찾을 수 없습니다.")
    if e.is_builtin:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "기본 제공 매핑은 삭제할 수 없습니다(비활성화만 가능).")
    db.delete(e)
    db.commit()
    return {"ok": True}
