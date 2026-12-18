"""Vulnerability matching engine (kept separate from inventory collection).

Input : current inventory (OS / middleware / database / opted-in packages)
        + vulnerability intelligence (``vulnerabilities`` / ``vulnerability_affects``).
Output: ``asset_findings`` with ``match_status``:

* ``confirmed``    - product AND version verified inside an explicit NVD range.
* ``needs_review`` - cannot be asserted automatically (no version bound,
                     platform-conditional CPE, distro back-ports, ambiguous
                     version format). Never silently promoted to confirmed.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from ..bootstrap import get_setting
from ..catalog import LINUX_DISTRO_KEYS, MSSQL_YEAR_BY_MAJOR, WINDOWS_CLIENT_BUILDS
from ..models import (
    AssetFinding,
    DatabaseInstance,
    FindingHistory,
    MiddlewareInstance,
    ProductCatalog,
    Server,
    ServerPackage,
    Vulnerability,
    VulnerabilityAffect,
    utcnow,
)
from . import versions

log = logging.getLogger("infra.vuln")


@dataclass
class Component:
    type: str  # os|middleware|database|package
    key: str  # unique per server
    name: str
    product_key: str | None
    version: str | None
    distro_packaged: bool = False


def os_product_key(server: Server) -> str | None:
    if server.os_family == "windows":
        m = re.search(r"Server\s+(\d{4})(\s*R2)?", server.os_name or "", re.I)
        if m:
            return f"windows_server_{m.group(1)}" + ("_r2" if m.group(2) else "")
        build = windows_build_number(server.os_build)
        return WINDOWS_CLIENT_BUILDS.get(build) if build else None
    if server.os_family == "linux":
        return LINUX_DISTRO_KEYS.get((server.os_distribution or "").lower())
    return None


def windows_build_number(os_build: str | None) -> int | None:
    parts = (os_build or "").split(".")
    try:
        return int(parts[2]) if len(parts) >= 3 else None
    except ValueError:
        return None


def server_components(db: Session, server: Server, catalog: dict[str, ProductCatalog]) -> list[Component]:
    comps: list[Component] = []
    os_key = os_product_key(server)
    os_version = server.os_build if server.os_family == "windows" else server.os_version
    comps.append(
        Component("os", "os", server.os_name or server.os_distribution or "OS", os_key, os_version,
                  distro_packaged=server.os_family == "linux")
    )
    linux = server.os_family == "linux"
    for m in db.scalars(select(MiddlewareInstance).where(MiddlewareInstance.server_id == server.id)):
        comps.append(
            Component(
                "middleware", f"mw:{m.instance_key}"[:255], m.display_name or m.product, m.product, m.version,
                distro_packaged=linux and (m.install_source == "os_package" or versions.is_distro_version(m.version or "")),
            )
        )
    # products reported both as middleware and as database (Redis) are matched once
    mw_seen = {(c.product_key, c.version) for c in comps if c.type == "middleware"}
    for d in db.scalars(select(DatabaseInstance).where(DatabaseInstance.server_id == server.id)):
        if (d.product, d.version) in mw_seen:
            continue
        comps.append(
            Component(
                "database", f"db:{d.instance_key}"[:255], d.display_name or d.product, d.product, d.version,
                distro_packaged=linux and (d.install_source == "os_package" or versions.is_distro_version(d.version or "")),
            )
        )
    # opted-in OS packages (catalog kind=package with nvd_sync enabled)
    alias_map: dict[str, ProductCatalog] = {}
    for e in catalog.values():
        if e.kind == "package" and e.nvd_sync:
            for a in e.aliases or []:
                alias_map[a.lower()] = e
    if alias_map:
        seen = set()
        rows = db.execute(
            select(ServerPackage.name, ServerPackage.version).where(
                ServerPackage.server_id == server.id, ServerPackage.kind == "package"
            )
        )
        for name, ver in rows:
            e = alias_map.get((name or "").lower())
            if e and (e.product_key, ver) not in seen:
                seen.add((e.product_key, ver))
                comps.append(Component("package", f"pkg:{name}:{ver}"[:255], name, e.product_key, ver, True))
    return comps


def cpe_pairs(entry: ProductCatalog, version: str | None = None) -> list[tuple[str, str]]:
    if not entry.cpe_vendor or not entry.cpe_product:
        return []
    pairs = [(entry.cpe_vendor, entry.cpe_product)] + [tuple(p) for p in (entry.cpe_alt or []) if len(p) == 2]
    if entry.product_key == "mssql":
        tokens = versions.tokenize(version or "")
        major = tokens[0] if tokens and isinstance(tokens[0], int) else None
        years = [MSSQL_YEAR_BY_MAJOR[major]] if major in MSSQL_YEAR_BY_MAJOR else (
            [] if version else list(MSSQL_YEAR_BY_MAJOR.values())
        )
        pairs += [("microsoft", f"sql_server_{y}") for y in years]
    return pairs


def _range_text(a: VulnerabilityAffect) -> str:
    parts = []
    if a.version_exact and a.version_exact != "-":
        parts.append(f"= {a.version_exact}" + (f" ({a.version_update})" if a.version_update else ""))
    if a.version_start_incl:
        parts.append(f">= {a.version_start_incl}")
    if a.version_start_excl:
        parts.append(f"> {a.version_start_excl}")
    if a.version_end_incl:
        parts.append(f"<= {a.version_end_incl}")
    if a.version_end_excl:
        parts.append(f"< {a.version_end_excl}")
    return ", ".join(parts) or "전체 버전(범위 미지정)"


def evaluate(a: VulnerabilityAffect, comp: Component, entry: ProductCatalog, policy: str) -> dict | None:
    """Returns a match dict or None when the component is not affected by this CPE row."""
    exact = a.version_exact if a.version_exact not in (None, "", "*", "-") else None
    tag = entry.cpe_version_tag
    if tag:
        if tag == "-":
            if exact and not exact[0].isdigit():
                return None  # row belongs to another edition (e.g. r2)
        else:
            if (a.version_exact or "").lower() != tag.lower():
                return None
            exact = None
    has_range = any((a.version_start_incl, a.version_start_excl, a.version_end_incl, a.version_end_excl))
    version = versions.upstream_version(comp.version or "")
    status, reason = "confirmed", "제품 및 버전이 NVD 영향 범위와 일치"

    if exact:
        if not exact[0].isdigit():
            status, reason = "needs_review", f"NVD 버전 표기({exact})를 자동 비교할 수 없음"
        else:
            c, sure = versions.compare(version, exact)
            if c != 0:
                return None
            if not sure or a.version_update:
                status, reason = "needs_review", "버전은 일치하나 업데이트/세부 빌드 조건 확인 필요"
    elif has_range:
        inside, sure = versions.in_range(
            version, a.version_start_incl, a.version_start_excl, a.version_end_incl, a.version_end_excl
        )
        if not inside:
            return None
        if not sure:
            status, reason = "needs_review", "버전 형식이 달라 범위 비교 결과가 불확실함"
    else:
        if policy == "ignore":
            return None
        status, reason = "needs_review", "NVD에 영향 버전 범위가 지정되지 않음(패치 수준으로 해소 여부 확인 필요)"

    if status == "confirmed":
        if a.conditional:
            status, reason = "needs_review", f"특정 플랫폼/구성 조건부 취약점: {a.condition_note or '조건 확인 필요'}"
        elif comp.distro_packaged:
            status, reason = "needs_review", "배포판 패키지(보안 패치 백포트 가능): 벤더 보안권고로 패치 여부 확인 필요"
    return {
        "match_status": status,
        "match_reason": reason[:1000],
        "affected_range": _range_text(a)[:255],
        "fixed_version": a.version_end_excl,
    }


def match_server(db: Session, server: Server, actor: str = "system") -> dict:
    catalog = {e.product_key: e for e in db.scalars(select(ProductCatalog))}
    policy = get_setting(db, "unbounded_match_policy", "needs_review")
    now = utcnow()
    stats = {"components": 0, "matched": 0, "new": 0, "auto_resolved": 0, "reopened": 0}
    found: dict[tuple[int, str], dict] = {}

    for comp in server_components(db, server, catalog):
        stats["components"] += 1
        entry = catalog.get(comp.product_key or "")
        if not entry or not entry.nvd_sync or not comp.version:
            continue
        pairs = cpe_pairs(entry, comp.version)
        if not pairs:
            continue
        cond = or_(*[and_(VulnerabilityAffect.cpe_vendor == v, VulnerabilityAffect.cpe_product == p) for v, p in pairs])
        rows = db.execute(
            select(VulnerabilityAffect, Vulnerability.source)
            .join(Vulnerability, Vulnerability.id == VulnerabilityAffect.vulnerability_id)
            .where(cond)
        )
        for a, vsource in rows:
            res = evaluate(a, comp, entry, policy)
            if res is None:
                continue
            key = (a.vulnerability_id, comp.key)
            prev = found.get(key)
            if prev and not (prev["match_status"] == "needs_review" and res["match_status"] == "confirmed"):
                continue
            found[key] = {
                **res,
                "component_type": comp.type,
                "component_name": comp.name[:255],
                "component_version": (comp.version or "")[:255],
                "data_source": "sample" if "sample" in (server.data_source, vsource) else "agent",
            }

    existing = {
        (f.vulnerability_id, f.component_key): f
        for f in db.scalars(select(AssetFinding).where(AssetFinding.server_id == server.id))
    }
    for (vid, ckey), res in found.items():
        f = existing.get((vid, ckey))
        if f is None:
            db.add(
                AssetFinding(
                    server_id=server.id, vulnerability_id=vid, component_key=ckey, status="open",
                    first_detected_at=now, last_detected_at=now, **res,
                )
            )
            stats["new"] += 1
            continue
        for k, v in res.items():
            setattr(f, k, v)
        f.last_detected_at = now
        if not f.is_present:
            f.is_present = True
            if f.status == "resolved":
                db.add(FindingHistory(finding_id=f.id, actor=actor, from_status="resolved", to_status="open",
                                      note="재매칭에서 다시 탐지되어 재오픈"))
                f.status, f.resolved_at = "open", None
                stats["reopened"] += 1
    for key, f in existing.items():
        if key in found or not f.is_present:
            continue
        f.is_present = False
        if f.status in ("open", "in_progress"):
            db.add(
                FindingHistory(
                    finding_id=f.id, actor=actor, from_status=f.status, to_status="resolved",
                    note="재매칭 결과 영향 대상에서 제외되어 자동 종결(자산 버전 변경, 매핑/정책 변경 포함)",
                )
            )
            f.status, f.resolved_at = "resolved", now
            stats["auto_resolved"] += 1
    stats["matched"] = len(found)
    return stats


def match_all(db: Session, actor: str = "system") -> dict:
    total = {"servers": 0, "matched": 0, "new": 0, "auto_resolved": 0, "reopened": 0}
    for server in db.scalars(select(Server).where(Server.is_active.is_(True))).all():
        st = match_server(db, server, actor)
        db.commit()
        total["servers"] += 1
        for k in ("matched", "new", "auto_resolved", "reopened"):
            total[k] += st[k]
    return total


def coverage(db: Session) -> list[dict]:
    """Explains, per product in the inventory, whether automatic matching is possible."""
    catalog = {e.product_key: e for e in db.scalars(select(ProductCatalog))}
    agg: dict[tuple[str, str | None], dict] = {}
    for server in db.scalars(select(Server).where(Server.is_active.is_(True))):
        for comp in server_components(db, server, catalog):
            k = (comp.type, comp.product_key)
            row = agg.setdefault(
                k, {"component_type": comp.type, "product_key": comp.product_key, "name": comp.name,
                    "instances": 0, "without_version": 0},
            )
            row["instances"] += 1
            if not comp.version:
                row["without_version"] += 1
    out = []
    for (ctype, pkey), row in agg.items():
        entry = catalog.get(pkey or "")
        if entry is None:
            state, detail = "unmapped", "제품-CPE 매핑이 없어 자동 매칭 불가 (System Settings에서 매핑 추가)"
        elif not entry.cpe_vendor:
            state, detail = "unmapped", "CPE 미지정"
        elif not entry.nvd_sync:
            state, detail = "disabled", entry.note or "NVD 자동 매칭 비활성"
        elif entry.last_synced_at is None:
            state, detail = "not_synced", "NVD 동기화가 아직 수행되지 않음"
        else:
            state, detail = "ok", f"최근 동기화 {entry.last_synced_at:%Y-%m-%d %H:%M} UTC, CVE {entry.last_sync_total or 0}건"
        if state == "ok" and row["without_version"]:
            detail += f" / 버전 미수집 {row['without_version']}건은 매칭 제외"
        out.append({**row, "display_name": entry.display_name if entry else row["name"], "state": state, "detail": detail})
    return sorted(out, key=lambda r: (r["component_type"], r["display_name"] or ""))
