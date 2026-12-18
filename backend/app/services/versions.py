"""Tolerant version parsing/comparison used by the vulnerability and EOL engines.

Every comparison returns ``(result, certain)``. ``certain=False`` means the
ordering involved non-numeric parts (rc1, sp2, letter suffixes ...) and the
caller must classify the outcome as "needs review" instead of asserting it.
"""
from __future__ import annotations

import re

_TOKEN = re.compile(r"\d+|[A-Za-z]+")


def tokenize(version: str) -> list[int | str]:
    return [int(t) if t.isdigit() else t.lower() for t in _TOKEN.findall(version or "")]


def upstream_version(version: str) -> str:
    """Strips distro packaging decorations: epoch ``1:`` and release ``-43.el8`` / ``+dfsg`` / ``~rc``."""
    v = (version or "").strip()
    if ":" in v and v.split(":", 1)[0].isdigit():
        v = v.split(":", 1)[1]
    return re.split(r"[-+~]", v, maxsplit=1)[0]


def is_distro_version(version: str) -> bool:
    v = (version or "").strip()
    return bool(re.search(r"[-+~]", v)) or (":" in v and v.split(":", 1)[0].isdigit())


def compare(a: str, b: str) -> tuple[int, bool]:
    ta, tb = tokenize(a), tokenize(b)
    if not ta or not tb:
        return 0, False
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else None
        y = tb[i] if i < len(tb) else None
        if x is None or y is None:
            other = y if x is None else x
            sign = -1 if x is None else 1
            if isinstance(other, int):
                if other == 0:
                    continue
                return sign, True
            return sign, False  # trailing qualifier: rc / sp / letter -> ambiguous
        if isinstance(x, int) and isinstance(y, int):
            if x != y:
                return (1 if x > y else -1), True
        elif isinstance(x, str) and isinstance(y, str):
            if x != y:
                single = len(x) == 1 and len(y) == 1  # 1.1.1k vs 1.1.1n
                return (1 if x > y else -1), single
        else:
            return (1 if isinstance(x, int) else -1), False
    return 0, True


def in_range(
    version: str,
    start_incl: str | None = None,
    start_excl: str | None = None,
    end_incl: str | None = None,
    end_excl: str | None = None,
) -> tuple[bool, bool]:
    """Returns (inside, certain)."""
    certain = True
    checks = (
        (start_incl, lambda c: c >= 0),
        (start_excl, lambda c: c > 0),
        (end_incl, lambda c: c <= 0),
        (end_excl, lambda c: c < 0),
    )
    for bound, ok in checks:
        if not bound:
            continue
        c, sure = compare(version, bound)
        certain = certain and sure
        if not ok(c):
            return False, certain
    return True, certain


def prefix_candidates(version: str) -> list[str]:
    """'19.3.0.0' -> ['19.3.0.0', '19.3.0', '19.3', '19'] for release-cycle lookup."""
    parts = re.split(r"[.\-_]", upstream_version(version))
    parts = [p for p in parts if p]
    return [".".join(parts[:n]) for n in range(len(parts), 0, -1)]
