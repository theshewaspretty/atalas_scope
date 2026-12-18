"""Detector plugin registry.

Every module inside ``plugins/middleware`` and ``plugins/database`` is loaded
automatically; each ``Detector`` subclass found there is registered. Supporting
a new product = adding one module with one class, no other change.
"""
from __future__ import annotations

import importlib
import pkgutil

from .base import Context, Detector

_KINDS = ("middleware", "database")


def load_detectors() -> list[Detector]:
    detectors: list[Detector] = []
    seen: set[type] = set()
    for kind in _KINDS:
        package = importlib.import_module(f"{__name__}.{kind}")
        for info in pkgutil.iter_modules(package.__path__):
            module = importlib.import_module(f"{package.__name__}.{info.name}")
            for obj in vars(module).values():
                if isinstance(obj, type) and issubclass(obj, Detector) and obj is not Detector and obj not in seen:
                    if obj.__module__ == module.__name__:
                        seen.add(obj)
                        detectors.append(obj())
    return detectors


def run_detectors(ctx: Context) -> tuple[list[dict], list[dict], list[dict]]:
    """Runs every detector. Returns (middleware, databases, errors)."""
    middleware, databases, errors = [], [], []
    for det in load_detectors():
        try:
            for item in det.detect(ctx) or []:
                (middleware if item.pop("_kind", det.kind) == "middleware" else databases).append(item)
        except Exception as exc:  # one broken detector must not stop the collection
            errors.append({"section": f"plugin:{det.name}", "message": f"{type(exc).__name__}: {exc}"[:300]})
    return middleware, databases, errors


__all__ = ["Context", "Detector", "load_detectors", "run_detectors"]
