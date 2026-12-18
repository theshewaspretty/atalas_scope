"""Vulnerability / EOL intelligence synchronisation.

Sources (all public, official endpoints):
* NVD CVE API 2.0            - CVE + CVSS + CPE applicability (per product in use)
* CISA KEV JSON feed         - known exploited vulnerabilities
* KISA 보호나라 RSS            - security notices; CVE IDs extracted from notice pages
* endoflife.date API         - product life-cycle dates
Manual upload (NVD JSON / CSV) covers air-gapped sites and vendor advisories.
"""
from __future__ import annotations

import csv
import io
import logging
import re
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import httpx
from defusedxml import ElementTree as SafeET
from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.orm import Session

from ..bootstrap import get_setting
from ..catalog import MSSQL_YEAR_BY_MAJOR
from ..config import get_settings
from ..database import SessionLocal
from ..models import (
    Advisory,
    AssetFinding,
    DatabaseInstance,
    EolCycle,
    KevEntry,
    MiddlewareInstance,
    ProductCatalog,
    Server,
    SyncRun,
    Vulnerability,
    VulnerabilityAffect,
    utcnow,
)
from .eol import evaluate_all_eol
from .vuln_match import match_all, os_product_key

log = logging.getLogger("infra.sync")
settings = get_settings()
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_UA = {"User-Agent": "infra-inventory/1.0 (asset & vulnerability management)"}


def _tls_context() -> ssl.SSLContext:
    """TLS trust for outbound feed requests. Certificates are always verified.

    Default: the operating system trust store (on Windows this includes CAs the
    organisation deployed, e.g. for a TLS-inspecting proxy). ``INFRA_CA_BUNDLE``
    pins a specific PEM bundle instead.
    """
    if settings.ca_bundle:
        return ssl.create_default_context(cafile=settings.ca_bundle)
    return ssl.create_default_context()


def _client() -> httpx.Client:
    return httpx.Client(timeout=settings.http_timeout_sec, headers=_UA, follow_redirects=True, verify=_tls_context())


def _parse_dt(v: str | None) -> datetime | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
        return d.astimezone(timezone.utc).replace(tzinfo=None) if d.tzinfo else d
    except ValueError:
        return None


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "None"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


# --------------------------------------------------------------------------
# NVD parsing / upsert
# --------------------------------------------------------------------------
def parse_cpe(criteria: str) -> dict | None:
    parts = re.split(r"(?<!\\):", criteria or "")
    if len(parts) < 6 or parts[0] != "cpe":
        return None
    clean = [p.replace("\\", "") for p in parts]
    version = clean[5]
    update_field = clean[6] if len(clean) > 6 else "*"
    return {
        "cpe_part": clean[2][:1],
        "cpe_vendor": clean[3][:128],
        "cpe_product": clean[4][:128],
        "version_exact": None if version == "*" else version[:128],
        "version_update": None if update_field in ("*", "-", "") else update_field[:64],
    }


def parse_nvd_cve(item: dict) -> dict | None:
    cve = item.get("cve") or item
    cve_id = cve.get("id")
    if not cve_id:
        return None
    desc = next((d.get("value") for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    out = {
        "cve_id": cve_id.upper(),
        "description": desc,
        "title": (desc or "").split(". ")[0][:200] if desc else None,
        "published_at": _parse_dt(cve.get("published")),
        "modified_at": _parse_dt(cve.get("lastModified")),
        "vuln_status": cve.get("vulnStatus"),
        "cvss_version": None, "cvss_score": None, "cvss_vector": None, "severity": "None",
        "attack_vector": None, "attack_complexity": None, "privileges_required": None, "user_interaction": None,
    }
    metrics = cve.get("metrics") or {}
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0")):
        lst = metrics.get(key)
        if not lst:
            continue
        m = next((x for x in lst if x.get("type") == "Primary"), lst[0])
        data = m.get("cvssData") or {}
        score = data.get("baseScore")
        sev = data.get("baseSeverity") or m.get("baseSeverity")
        out.update(
            cvss_version=ver,
            cvss_score=score,
            cvss_vector=(data.get("vectorString") or "")[:255] or None,
            severity=sev.capitalize() if sev else severity_from_score(score),
            attack_vector=data.get("attackVector") or data.get("accessVector"),
            attack_complexity=data.get("attackComplexity") or data.get("accessComplexity"),
            privileges_required=data.get("privilegesRequired") or data.get("authentication"),
            user_interaction=data.get("userInteraction"),
        )
        break
    out["cwe_ids"] = sorted(
        {d.get("value") for w in cve.get("weaknesses", []) for d in w.get("description", []) if d.get("value", "").startswith("CWE-")}
    ) or None
    out["references"] = [
        {"url": r.get("url"), "source": r.get("source"), "tags": r.get("tags")}
        for r in (cve.get("references") or [])[:30]
        if r.get("url")
    ] or None

    affects, seen = [], set()
    for conf in cve.get("configurations") or []:
        nodes = conf.get("nodes") or []
        conditional = (conf.get("operator") or "").upper() == "AND" and len(nodes) > 1
        note = None
        if conditional:
            platforms = []
            for n in nodes:
                for m in n.get("cpeMatch") or []:
                    if not m.get("vulnerable"):
                        p = parse_cpe(m.get("criteria", ""))
                        if p:
                            platforms.append(f"{p['cpe_vendor']}:{p['cpe_product']}")
            note = "다음 환경과 결합 시 영향: " + ", ".join(sorted(set(platforms))[:8]) if platforms else None
        for n in nodes:
            for m in n.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                p = parse_cpe(m.get("criteria", ""))
                if not p:
                    continue
                row = {
                    **p,
                    "version_start_incl": m.get("versionStartIncluding"),
                    "version_start_excl": m.get("versionStartExcluding"),
                    "version_end_incl": m.get("versionEndIncluding"),
                    "version_end_excl": m.get("versionEndExcluding"),
                    "criteria": (m.get("criteria") or "")[:512],
                    "conditional": conditional,
                    "condition_note": note,
                }
                k = tuple(row[x] for x in (
                    "cpe_vendor", "cpe_product", "version_exact", "version_update", "version_start_incl",
                    "version_start_excl", "version_end_incl", "version_end_excl", "conditional",
                ))
                if k not in seen:
                    seen.add(k)
                    affects.append(row)
    out["affects"] = affects
    return out


def catalog_pairs(db: Session) -> set[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()
    for e in db.scalars(select(ProductCatalog)):
        if e.cpe_vendor and e.cpe_product:
            pairs.add((e.cpe_vendor, e.cpe_product))
        for p in e.cpe_alt or []:
            if len(p) == 2:
                pairs.add((p[0], p[1]))
        if e.product_key == "mssql":
            pairs |= {("microsoft", f"sql_server_{y}") for y in MSSQL_YEAR_BY_MAJOR.values()}
    return pairs


def upsert_cve(db: Session, parsed: dict, pairs: set[tuple[str, str]] | None, kev_ids: set[str], source: str = "nvd") -> None:
    """Stores a CVE. Only CPE rows for cataloged products are kept (keeps the DB small)."""
    affects = parsed.pop("affects", [])
    if pairs is not None:
        affects = [a for a in affects if (a["cpe_vendor"], a["cpe_product"]) in pairs]
    v = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == parsed["cve_id"]))
    if v is None:
        v = Vulnerability(cve_id=parsed["cve_id"], source=source)
        db.add(v)
    elif v.source == "manual" and source == "nvd":
        v.source = "nvd"
    kev_title = v.title if v.is_kev and v.title else None
    for k, val in parsed.items():
        if k != "cve_id" and (val is not None or k in ("cvss_score",)):
            setattr(v, k, val)
    if kev_title:
        v.title = kev_title
    v.is_kev = v.cve_id in kev_ids
    v.fetched_at = utcnow()
    v.affects = [VulnerabilityAffect(**a) for a in affects[:5000]]
    db.flush()  # makes the row visible to later lookups in the same batch


# --------------------------------------------------------------------------
# NVD sync
# --------------------------------------------------------------------------
def products_in_use(db: Session) -> set[str]:
    keys: set[str] = set(db.scalars(select(MiddlewareInstance.product).distinct()))
    keys |= set(db.scalars(select(DatabaseInstance.product).distinct()))
    for s in db.scalars(select(Server).where(Server.is_active.is_(True))):
        k = os_product_key(s)
        if k:
            keys.add(k)
    keys |= set(
        db.scalars(select(ProductCatalog.product_key).where(ProductCatalog.kind == "package", ProductCatalog.nvd_sync.is_(True)))
    )
    return keys


def _nvd_get(client: httpx.Client, params: dict) -> dict:
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    delay = 0.8 if settings.nvd_api_key else 6.5  # NVD public rate limit: 5 requests / 30 s
    last_exc: Exception | None = None
    for attempt in range(5):
        try:
            r = client.get(settings.nvd_api_url, params=params, headers=headers)
            if r.status_code == 200:
                time.sleep(delay)
                return r.json()
            if r.status_code == 404:
                time.sleep(delay)
                return {"totalResults": 0, "vulnerabilities": []}
            last_exc = RuntimeError(f"NVD HTTP {r.status_code}: {r.text[:200]}")
        except httpx.HTTPError as exc:
            last_exc = exc
        time.sleep(delay * (attempt + 2))
    raise last_exc or RuntimeError("NVD request failed")


def _entry_pairs_for_sync(db: Session, e: ProductCatalog) -> list[tuple[str, str, str]]:
    part = e.cpe_part or "a"
    pairs = [(part, e.cpe_vendor, e.cpe_product)] + [(part, p[0], p[1]) for p in (e.cpe_alt or []) if len(p) == 2]
    if e.product_key == "mssql":
        majors = set()
        for ver in db.scalars(select(DatabaseInstance.version).where(DatabaseInstance.product == "mssql")):
            m = re.match(r"(\d+)\.", ver or "")
            if m:
                majors.add(int(m.group(1)))
        pairs += [(part, "microsoft", f"sql_server_{MSSQL_YEAR_BY_MAJOR[m]}") for m in sorted(majors) if m in MSSQL_YEAR_BY_MAJOR]
    return pairs


def sync_nvd(db: Session, run: SyncRun, product_keys: list[str] | None = None, full: bool = False) -> str:
    in_use = products_in_use(db)
    q = select(ProductCatalog).where(ProductCatalog.nvd_sync.is_(True), ProductCatalog.cpe_vendor.is_not(None))
    entries = [e for e in db.scalars(q) if (e.product_key in product_keys if product_keys else e.product_key in in_use)]
    if not entries:
        return "동기화 대상 제품이 없습니다(인벤토리에 수집된 제품 중 NVD 매핑·활성화된 항목 없음)."
    pairs = catalog_pairs(db)
    kev_ids = set(db.scalars(select(KevEntry.cve_id)))
    notes, failed = [], 0
    with _client() as client:
        for e in entries:
            now = utcnow()
            incremental = (
                not full and e.last_synced_at is not None and (now - e.last_synced_at) < timedelta(days=110)
            )
            total_for_entry = 0
            try:
                for part, vendor, product in _entry_pairs_for_sync(db, e):
                    params = {"virtualMatchString": f"cpe:2.3:{part}:{vendor}:{product}", "resultsPerPage": 2000}
                    if incremental:
                        params["lastModStartDate"] = (e.last_synced_at - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
                        params["lastModEndDate"] = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
                    start = 0
                    while True:
                        data = _nvd_get(client, {**params, "startIndex": start})
                        items = data.get("vulnerabilities") or []
                        for item in items:
                            parsed = parse_nvd_cve(item)
                            if parsed:
                                upsert_cve(db, parsed, pairs, kev_ids)
                                run.items_changed += 1
                        run.items_fetched += len(items)
                        total_for_entry += len(items)
                        db.commit()
                        start += len(items)
                        if not items or start >= int(data.get("totalResults") or 0):
                            break
                e.last_synced_at = now
                if not incremental:
                    e.last_sync_total = total_for_entry
                else:
                    e.last_sync_total = (e.last_sync_total or 0) + 0
                db.commit()
                notes.append(f"{e.product_key}: {total_for_entry}건{' (증분)' if incremental else ''}")
            except Exception as exc:
                db.rollback()
                failed += 1
                log.exception("NVD sync failed for %s", e.product_key)
                notes.append(f"{e.product_key}: 실패 - {str(exc)[:150]}")
    if failed:
        run.status = "partial" if failed < len(entries) else "failed"
    return "; ".join(notes)


def fetch_cves_by_id(db: Session, cve_ids: list[str], limit: int = 40) -> int:
    known = set(db.scalars(select(Vulnerability.cve_id).where(Vulnerability.cve_id.in_(cve_ids)))) if cve_ids else set()
    todo = [c for c in dict.fromkeys(cve_ids) if c not in known][:limit]
    if not todo:
        return 0
    pairs = catalog_pairs(db)
    kev_ids = set(db.scalars(select(KevEntry.cve_id)))
    n = 0
    with _client() as client:
        for cve_id in todo:
            try:
                data = _nvd_get(client, {"cveId": cve_id})
            except Exception:
                log.warning("NVD lookup failed for %s", cve_id)
                continue
            for item in data.get("vulnerabilities") or []:
                parsed = parse_nvd_cve(item)
                if parsed:
                    upsert_cve(db, parsed, pairs, kev_ids)
                    n += 1
            db.commit()
    return n


# --------------------------------------------------------------------------
# CISA KEV
# --------------------------------------------------------------------------
def sync_kev(db: Session, run: SyncRun) -> str:
    with _client() as client:
        r = client.get(settings.kev_url)
        r.raise_for_status()
        data = r.json()
    rows = []
    for v in data.get("vulnerabilities") or []:
        cid = (v.get("cveID") or "").upper()
        if not cid:
            continue
        rows.append(
            {
                "cve_id": cid[:32], "vendor": (v.get("vendorProject") or "")[:255], "product": (v.get("product") or "")[:255],
                "name": v.get("vulnerabilityName"), "date_added": v.get("dateAdded"), "due_date": v.get("dueDate"),
                "required_action": v.get("requiredAction"), "ransomware_use": (v.get("knownRansomwareCampaignUse") or "")[:32],
                "notes": v.get("notes"),
            }
        )
    rows = list({r["cve_id"]: r for r in rows}.values())
    db.execute(delete(KevEntry))
    if rows:
        db.execute(insert(KevEntry), rows)
    kev_sub = select(KevEntry.cve_id)
    db.execute(update(Vulnerability).where(Vulnerability.cve_id.in_(kev_sub)).values(is_kev=True))
    db.execute(update(Vulnerability).where(Vulnerability.cve_id.not_in(kev_sub), Vulnerability.is_kev.is_(True)).values(is_kev=False))
    names = {r["cve_id"]: r["name"] for r in rows if r["name"]}
    for v in db.scalars(select(Vulnerability).where(Vulnerability.is_kev.is_(True))):
        if v.cve_id in names:
            v.title = names[v.cve_id]
    run.items_fetched = len(rows)
    run.items_changed = len(rows)
    matched = db.scalar(select(func.count()).select_from(Vulnerability).where(Vulnerability.is_kev.is_(True)))
    return f"KEV 카탈로그 {data.get('catalogVersion')} / {len(rows)}건, 보유 CVE 중 KEV {matched}건"


# --------------------------------------------------------------------------
# KISA 보호나라
# --------------------------------------------------------------------------
_KEYWORD_SYNONYMS = {"microsoft": ["ms ", "microsoft", "윈도우", "windows"], "oracle": ["oracle", "오라클"], "tmaxsoft": ["tmax", "티맥스"]}
_STOP = {"server", "linux", "enterprise", "database", "http", "application", "the", "software", "red", "hat"}


def parse_kisa_rss(xml_text: str) -> list[dict]:
    root = SafeET.fromstring(xml_text.strip())
    out = []
    for item in root.iter("item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        pub = (item.findtext("pubDate") or "").strip()
        if not title or not link:
            continue
        ntt = parse_qs(urlparse(link).query).get("nttId", [None])[0]
        published = None
        for fmt in ("%Y-%m-%d", "%a, %d %b %Y %H:%M:%S %z"):
            try:
                published = datetime.strptime(pub, fmt).replace(tzinfo=None)
                break
            except ValueError:
                continue
        out.append({"advisory_id": ntt or link[-64:], "title": title, "url": link, "published_at": published})
    return out


def _html_to_text(html: str) -> str:
    html = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html)
    text = re.sub(r"(?s)<[^>]+>", " ", html)
    return re.sub(r"\s+", " ", text)


def sync_kisa(db: Session, run: SyncRun) -> str:
    with _client() as client:
        r = client.get(settings.kisa_rss_url)
        r.raise_for_status()
        items = parse_kisa_rss(r.content.decode("utf-8", errors="replace"))
        run.items_fetched = len(items)
        for it in items:
            adv = db.scalar(select(Advisory).where(Advisory.source == "kisa", Advisory.advisory_id == it["advisory_id"]))
            if adv is None:
                db.add(Advisory(source="kisa", **it))
                run.items_changed += 1
            else:
                adv.title, adv.url = it["title"], it["url"]
        db.commit()

        limit = int(get_setting(db, "kisa_detail_fetch_limit", 30) or 0)
        pending = db.scalars(
            select(Advisory)
            .where(Advisory.source == "kisa", Advisory.detail_fetched.is_(False), Advisory.url.is_not(None))
            .order_by(Advisory.published_at.desc())
            .limit(limit)
        ).all()
        fetched, new_cves = 0, []
        for adv in pending:
            try:
                page = client.get(adv.url)
                page.raise_for_status()
                text = _html_to_text(page.text)
                ids = sorted({m.upper() for m in CVE_RE.findall(text)})
                adv.cve_ids = ids or None
                adv.detail_fetched = True
                fetched += 1
                new_cves += ids
                time.sleep(1.0)  # be polite to the public site
            except httpx.HTTPError as exc:
                log.warning("KISA detail fetch failed %s: %s", adv.url, exc)
        db.commit()
    enriched = fetch_cves_by_id(db, new_cves) if new_cves else 0
    refresh_advisory_links(db)
    db.commit()
    return f"RSS {len(items)}건, 신규 {run.items_changed}건, 상세 {fetched}건 조회, CVE {len(set(new_cves))}개 추출(NVD 보강 {enriched}건)"


def refresh_advisory_links(db: Session) -> None:
    """CVE-based link = real finding count. Keyword link = reference only (never a finding)."""
    in_use = products_in_use(db)
    catalog = [e for e in db.scalars(select(ProductCatalog)) if e.product_key in in_use]
    keywords: dict[str, set[str]] = {}
    for e in catalog:
        words = set()
        for token in re.split(r"[\s/]+", e.display_name.lower()):
            if len(token) >= 3 and token not in _STOP:
                words.add(token)
        for syn in _KEYWORD_SYNONYMS.get(e.cpe_vendor or "", []):
            words.add(syn)
        keywords[e.display_name] = words
    for adv in db.scalars(select(Advisory)):
        title = f" {adv.title.lower()} "
        adv.keyword_products = sorted(name for name, words in keywords.items() if any(w in title for w in words)) or None
        count = 0
        if adv.cve_ids:
            count = db.scalar(
                select(func.count(func.distinct(AssetFinding.server_id)))
                .join(Vulnerability, Vulnerability.id == AssetFinding.vulnerability_id)
                .where(Vulnerability.cve_id.in_(adv.cve_ids), AssetFinding.is_present.is_(True))
            ) or 0
        adv.affected_server_count = count


# --------------------------------------------------------------------------
# EOL (endoflife.date)
# --------------------------------------------------------------------------
def sync_eol(db: Session, run: SyncRun) -> str:
    slugs = sorted({s for s in db.scalars(select(ProductCatalog.eol_slug)) if s})
    ok, failed = 0, []
    with _client() as client:
        for slug in slugs:
            try:
                r = client.get(f"{settings.eol_api_url}/{slug}.json")
                r.raise_for_status()
                cycles = r.json()
            except (httpx.HTTPError, ValueError) as exc:
                failed.append(f"{slug}({str(exc)[:60]})")
                continue
            db.execute(delete(EolCycle).where(EolCycle.slug == slug))
            rows, seen = [], set()
            for c in cycles:
                cycle = str(c.get("cycle"))[:64]
                if cycle in seen:
                    continue
                seen.add(cycle)

                def norm(v):
                    return None if v is None else str(v).lower()[:16]

                rows.append(
                    {
                        "slug": slug, "cycle": cycle, "release_date": norm(c.get("releaseDate")), "eol": norm(c.get("eol")),
                        "support": norm(c.get("support")), "extended_support": norm(c.get("extendedSupport")),
                        "latest": (str(c.get("latest"))[:64] if c.get("latest") is not None else None), "lts": norm(c.get("lts")),
                    }
                )
            if rows:
                db.execute(insert(EolCycle), rows)
            db.commit()
            ok += 1
            run.items_fetched += len(rows)
            time.sleep(0.3)
    evaluated = evaluate_all_eol(db)
    run.items_changed = evaluated
    if failed:
        run.status = "partial"
    return f"제품 {ok}/{len(slugs)}개 수명주기 갱신, 컴포넌트 {evaluated}건 평가" + (f", 실패: {', '.join(failed)}" if failed else "")


# --------------------------------------------------------------------------
# manual upload
# --------------------------------------------------------------------------
def import_nvd_json(db: Session, data: dict) -> int:
    items = data.get("vulnerabilities") or data.get("CVE_Items") or (data if isinstance(data, list) else [])
    pairs = catalog_pairs(db)
    kev_ids = set(db.scalars(select(KevEntry.cve_id)))
    n = 0
    for item in items:
        parsed = parse_nvd_cve(item) if isinstance(item, dict) else None
        if parsed:
            upsert_cve(db, parsed, pairs, kev_ids, source="manual")
            n += 1
    db.commit()
    return n


def import_cve_csv(db: Session, text: str) -> int:
    """Columns: cve_id,title,description,cvss_score,cvss_vector,severity,cpe_vendor,cpe_product,
    version_exact,version_start_incl,version_start_excl,version_end_incl,version_end_excl,reference_url,published_at
    Several rows with the same cve_id add several affected ranges."""
    grouped: dict[str, dict] = {}
    for row in csv.DictReader(io.StringIO(text)):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        m = CVE_RE.fullmatch(row.get("cve_id", ""))
        if not m:
            continue
        cid = row["cve_id"].upper()
        g = grouped.setdefault(cid, {"row": row, "affects": []})
        if row.get("cpe_vendor") and row.get("cpe_product"):
            g["affects"].append(
                {
                    "cpe_part": "a", "cpe_vendor": row["cpe_vendor"].lower(), "cpe_product": row["cpe_product"].lower(),
                    "version_exact": row.get("version_exact") or None, "version_update": None,
                    "version_start_incl": row.get("version_start_incl") or None,
                    "version_start_excl": row.get("version_start_excl") or None,
                    "version_end_incl": row.get("version_end_incl") or None,
                    "version_end_excl": row.get("version_end_excl") or None,
                    "criteria": f"manual:{row['cpe_vendor']}:{row['cpe_product']}", "conditional": False, "condition_note": None,
                }
            )
    kev_ids = set(db.scalars(select(KevEntry.cve_id)))
    for cid, g in grouped.items():
        row = g["row"]
        try:
            score = float(row["cvss_score"]) if row.get("cvss_score") else None
        except ValueError:
            score = None
        sev = (row.get("severity") or "").capitalize()
        parsed = {
            "cve_id": cid, "title": row.get("title") or None, "description": row.get("description") or None,
            "cvss_score": score, "cvss_vector": row.get("cvss_vector") or None,
            "cvss_version": "3.1" if (row.get("cvss_vector") or "").startswith("CVSS:3.1") else None,
            "severity": sev if sev in ("Critical", "High", "Medium", "Low", "None") else severity_from_score(score),
            "published_at": _parse_dt(row.get("published_at")),
            "references": [{"url": row["reference_url"], "source": "manual"}] if row.get("reference_url") else None,
            "affects": g["affects"],
        }
        upsert_cve(db, parsed, None, kev_ids, source="manual")
    db.commit()
    return len(grouped)


def import_advisory_csv(db: Session, text: str) -> int:
    """Columns: source,advisory_id,title,url,published_at,cve_ids(; separated),summary"""
    n = 0
    for row in csv.DictReader(io.StringIO(text)):
        row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        if not row.get("advisory_id") or not row.get("title"):
            continue
        source = (row.get("source") or "manual").lower()[:32]
        adv = db.scalar(select(Advisory).where(Advisory.source == source, Advisory.advisory_id == row["advisory_id"]))
        if adv is None:
            adv = Advisory(source=source, advisory_id=row["advisory_id"][:128], title=row["title"])
            db.add(adv)
        adv.title = row["title"]
        adv.url = row.get("url") or None
        adv.published_at = _parse_dt(row.get("published_at"))
        adv.summary = row.get("summary") or None
        adv.cve_ids = sorted({c.upper() for c in CVE_RE.findall(row.get("cve_ids", ""))}) or None
        adv.detail_fetched = True
        n += 1
    db.flush()
    refresh_advisory_links(db)
    db.commit()
    return n


# --------------------------------------------------------------------------
# job runner
# --------------------------------------------------------------------------
_locks: dict[str, threading.Lock] = {}
SOURCES = ("nvd", "kev", "kisa", "eol", "match")


def _execute(source: str, run_id: int, kwargs: dict) -> None:
    with SessionLocal() as db:
        run = db.get(SyncRun, run_id)
        try:
            if source == "nvd":
                msg = sync_nvd(db, run, kwargs.get("product_keys"), bool(kwargs.get("full")))
                st = match_all(db, actor="system")
                refresh_advisory_links(db)
                msg += f" | 재매칭: 서버 {st['servers']}대, 신규 {st['new']}건, 자동종결 {st['auto_resolved']}건"
            elif source == "kev":
                msg = sync_kev(db, run)
            elif source == "kisa":
                msg = sync_kisa(db, run)
            elif source == "eol":
                msg = sync_eol(db, run)
            elif source == "match":
                st = match_all(db, actor=kwargs.get("actor") or "system")
                evaluate_all_eol(db)
                refresh_advisory_links(db)
                run.items_fetched, run.items_changed = st["servers"], st["new"] + st["auto_resolved"] + st["reopened"]
                msg = f"서버 {st['servers']}대 매칭: 탐지 {st['matched']}건, 신규 {st['new']}건, 자동종결 {st['auto_resolved']}건, 재오픈 {st['reopened']}건"
            else:
                raise ValueError(f"unknown source {source}")
            run = db.get(SyncRun, run_id)
            if run.status == "running":
                run.status = "success"
            run.message = msg[:4000]
        except Exception as exc:
            db.rollback()
            log.exception("sync %s failed", source)
            run = db.get(SyncRun, run_id)
            run.status = "failed"
            run.message = f"{type(exc).__name__}: {str(exc)[:1500]}"
        run.finished_at = utcnow()
        db.commit()


def start_sync(source: str, triggered_by: str, wait: bool = False, **kwargs) -> tuple[int | None, str]:
    """Starts a sync job in a worker thread. Returns (run_id, message)."""
    if source not in SOURCES:
        raise ValueError(f"unknown source {source}")
    lock = _locks.setdefault(source, threading.Lock())
    if not lock.acquire(blocking=False):
        return None, "이미 실행 중인 동기화 작업이 있습니다."
    with SessionLocal() as db:
        run = SyncRun(source=source, triggered_by=triggered_by)
        db.add(run)
        db.commit()
        run_id = run.id

    def _job():
        try:
            _execute(source, run_id, kwargs)
        finally:
            lock.release()

    if wait:
        _job()
    else:
        threading.Thread(target=_job, name=f"sync-{source}", daemon=True).start()
    return run_id, "started"
