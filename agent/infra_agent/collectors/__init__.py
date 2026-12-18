"""OS collectors.

``common`` gathers everything psutil exposes on every platform; ``linux`` and
``windows`` add OS specific sections. A new OS is added by creating a module
with a ``collect(payload, errors)`` function and registering it in ``OS_COLLECTORS``.
"""
from __future__ import annotations

import sys

from . import common


def os_collector():
    if sys.platform.startswith("win"):
        from . import windows

        return windows
    if sys.platform.startswith("linux"):
        from . import linux

        return linux
    return None


__all__ = ["common", "os_collector"]
