"""End-of-life evaluation for OS / middleware / database components.

A component past its EOL date is a risk even when no CVE is matched, so EOL is
tracked independently from the CVE engine. Products without a public feed are
reported as ``unknown`` (never assumed to be supported).
"""
from __future__ import annotations

import re
from datetime import date, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import EolCycle, EolFinding, ProductCatalog, Server, utcnow
from . import versions
from .vuln_match import Component, server_components, windows_build_number

settings = get_settings()


def _cycle_map(db: Session, slug: str, cache: dict) -> dict[str, EolCycle]:
    if slug not in cache:
        cache[slug] = {c.cycle.lower(): c for c in db.scalars(select(EolCycle).where(EolCycle.slug == slug))}
    return cache[slug]


def pick_cycle(entry: ProductCatalog, comp: Component, server: Server, cycles: dict[str, EolCycle]) -> EolCycle | None:
    if not cycles:
        return None
    slug = entry.eol_slug
    if slug == "windows-server":
        m = re.match(r"windows_server_(\d{4})(_r2)?", entry.product_key)
        return cycles.get(f"{m.group(1)}{'-r2' if m.group(2) else ''}") if m else None
    if slug == "windows":
        build = windows_build_number(server.os_build)
        if not build:
            return None
        cands = [c for c in cycles.values() if (c.latest or "").endswith(f".{build}")]
        if not cands:
            return None
        name = (server.os_name or "").lower()
        want = "lts" if "ltsc" in name else ("-e" if re.search(r"enterprise|education", name) else "-w")
        for c in cands:
            if want == "lts" and "lts" in c.cycle.lower():
                return c
            if want != "lts" and c.cycle.lower().endswith(want) and "lts" not in c.cycle.lower():
                return c
        plain = [c for c in cands if not re.search(r"-(e|w)$|lts", c.cycle.lower())]
        return (plain or cands)[0]
    if not comp.version:
        return None
    if slug == "mssqlserver":
        tokens = versions.tokenize(comp.version)
        if len(tokens) < 3 or not all(isinstance(t, int) for t in tokens[:3]):
            return None
        # service-pack cycles (13.0-sp2 ...) are told apart by build: pick the cycle
        # with the smallest "latest" build that is still >= the installed build.
        best = None
        for c in cycles.values():
            ct = versions.tokenize(c.cycle)
            if len(ct) < 2 or ct[0] != tokens[0] or ct[1] != tokens[1]:
                continue
            lt = versions.tokenize((c.latest or "").split(" ")[0])
            if len(lt) < 3 or not isinstance(lt[2], int) or lt[2] < tokens[2]:
                continue
            if best is None or lt[2] < best[0]:
                best = (lt[2], c)
        return best[1] if best else None
    for cand in versions.prefix_candidates(comp.version):
        c = cycles.get(cand.lower())
        if c is not None:
            return c
    return None


def eol_status(eol: str | None, today: date) -> tuple[str, str | None]:
    v = (eol or "").strip().lower()
    if v in ("", "none", "null"):
        return "unknown", None
    if v == "false":
        return "supported", None
    if v == "true":
        return "eol", None
    try:
        d = date.fromisoformat(v)
    except ValueError:
        return "unknown", None
    if d <= today:
        return "eol", v
    if d <= today + timedelta(days=settings.eol_soon_days):
        return "eol_soon", v
    return "supported", v


def evaluate_server_eol(db: Session, server: Server, cache: dict | None = None) -> int:
    cache = cache if cache is not None else {}
    catalog = {e.product_key: e for e in db.scalars(select(ProductCatalog))}
    today = utcnow().date()
    existing = {f.component_key: f for f in db.scalars(select(EolFinding).where(EolFinding.server_id == server.id))}
    seen = set()
    for comp in server_components(db, server, catalog):
        if comp.type == "package":
            continue
        entry = catalog.get(comp.product_key or "")
        cycle = None
        if entry is not None and entry.eol_slug:
            cycle = pick_cycle(entry, comp, server, _cycle_map(db, entry.eol_slug, cache))
        status, eol_date = eol_status(cycle.eol, today) if cycle else ("unknown", None)
        values = {
            "component_type": comp.type,
            "product": (entry.display_name if entry else comp.name)[:128],
            "version": (comp.version or None),
            "slug": entry.eol_slug if entry else None,
            "cycle": cycle.cycle if cycle else None,
            "eol_date": eol_date,
            "latest": cycle.latest if cycle else None,
            "status": status,
            "evaluated_at": utcnow(),
            "data_source": "sample" if server.data_source == "sample" else "agent",
        }
        seen.add(comp.key)
        row = existing.get(comp.key)
        if row is None:
            db.add(EolFinding(server_id=server.id, component_key=comp.key, **values))
        else:
            for k, v in values.items():
                setattr(row, k, v)
    for key, row in existing.items():
        if key not in seen:
            db.delete(row)
    return len(seen)


def evaluate_all_eol(db: Session) -> int:
    cache: dict = {}
    n = 0
    for server in db.scalars(select(Server).where(Server.is_active.is_(True))).all():
        n += evaluate_server_eol(db, server, cache)
    db.commit()
    return n
