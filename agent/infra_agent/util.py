"""Shared helpers. Everything here is read-only: no file is written, no service is touched."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import zipfile

IS_WINDOWS = os.name == "nt"
MAX_READ = 2 * 1024 * 1024

# ---- sensitive data masking ---------------------------------------------------
_SECRET_WORDS = r"(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|credential|auth)"
_MASKS = [
    (re.compile(r"(?i)([\w.\-]*" + _SECRET_WORDS + r"[\w.\-]*\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s;,&]+)"), r"\1****"),
    (re.compile(r"(?i)((?:--?|/)[\w\-]*" + _SECRET_WORDS + r"[\w\-]*\s+)(\S+)"), r"\1****"),
    (re.compile(r"(://[^/\s:@]+:)([^@\s/]+)(@)"), r"\1****\3"),
]


def mask_secrets(text: str | None) -> str | None:
    """Masks passwords / tokens before anything leaves the host."""
    if not text:
        return text
    for pat, repl in _MASKS:
        text = pat.sub(repl, text)
    return text


# ---- read-only command execution ------------------------------------------------
def run(args: list[str], timeout: float = 15, merge_stderr: bool = True) -> str | None:
    """Runs a fixed, read-only query command (never through a shell). Returns its output or None."""
    try:
        kwargs = {}
        if IS_WINDOWS:
            kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
        proc = subprocess.run(
            args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,
            stdin=subprocess.DEVNULL, timeout=timeout, shell=False, **kwargs,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    out = proc.stdout or b""
    for enc in ("utf-8", "cp949", "latin-1"):
        try:
            return out.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def which(name: str) -> str | None:
    paths = os.environ.get("PATH", "").split(os.pathsep) + ["/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/local/bin"]
    exts = [""] + (os.environ.get("PATHEXT", ".EXE").split(os.pathsep) if IS_WINDOWS else [])
    for p in paths:
        for ext in exts:
            cand = os.path.join(p, name + ext)
            if os.path.isfile(cand):
                return cand
    return None


# ---- file helpers ---------------------------------------------------------------
def read_text(path: str | None, limit: int = MAX_READ) -> str | None:
    if not path:
        return None
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit)
    except OSError:
        return None
    for enc in ("utf-8", "cp949", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def first_existing(*paths: str | None) -> str | None:
    for p in paths:
        if p and os.path.exists(p):
            return p
    return None


def read_zip_member(jar: str, member: str, limit: int = 65536) -> str | None:
    try:
        with zipfile.ZipFile(jar) as z, z.open(member) as fh:
            return fh.read(limit).decode("utf-8", errors="replace")
    except (OSError, KeyError, zipfile.BadZipFile):
        return None


def file_mtime_date(path: str | None) -> str | None:
    """Best-effort install date (directory creation/modification time)."""
    if not path:
        return None
    try:
        import datetime

        st = os.stat(path)
        ts = st.st_ctime if IS_WINDOWS else st.st_mtime
        return datetime.date.fromtimestamp(ts).isoformat()
    except OSError:
        return None


def find_version(text: str | None, pattern: str = r"(\d+\.\d+(?:\.\d+){0,3})") -> str | None:
    if not text:
        return None
    m = re.search(pattern, text)
    return m.group(1) if m else None


def jvm_prop(cmdline: list[str] | str, name: str) -> str | None:
    """Value of a ``-Dname=value`` JVM argument."""
    args = cmdline if isinstance(cmdline, list) else cmdline.split()
    prefix = f"-D{name}="
    for a in args:
        if a.startswith(prefix):
            return a[len(prefix):].strip('"') or None
    return None


def arg_value(cmdline: list[str], *names: str) -> str | None:
    """Value of ``--name value`` / ``--name=value`` / ``-n value`` style arguments."""
    for i, a in enumerate(cmdline):
        for n in names:
            if a == n and i + 1 < len(cmdline):
                return cmdline[i + 1]
            if a.startswith(n + "="):
                return a[len(n) + 1:]
    return None


def parse_host_port(text: str) -> tuple[str | None, int | None]:
    """Extracts host and port from URL-like strings (http://h:p, jdbc:mysql://h:p/db, h:p)."""
    m = re.search(r"(?://|@)(?:[^@/\s]+@)?(\[[0-9a-fA-F:]+\]|[A-Za-z0-9_.\-]+)(?::(\d{1,5}))?", text)
    if not m:
        m = re.search(r"^\s*(\[[0-9a-fA-F:]+\]|[A-Za-z0-9_.\-]+):(\d{1,5})\b", text)
    if not m:
        return None, None
    host = m.group(1).strip("[]")
    port = int(m.group(2)) if m.group(2) else None
    return host, port


_JDBC_DEFAULT_PORTS = {
    "oracle": 1521, "mysql": 3306, "mariadb": 3306, "postgresql": 5432, "sqlserver": 1433, "tibero": 8629,
    "db2": 50000, "altibase": 20300, "mongodb": 27017,
}


def jdbc_refs(text: str | None, limit: int = 20) -> list[dict]:
    """Finds database connection URLs in configuration text (credentials are masked)."""
    refs, seen = [], set()
    for m in re.finditer(r"(jdbc:[a-z0-9]+:[^\s\"'<>]+|mongodb(?:\+srv)?://[^\s\"'<>]+)", text or "", re.I):
        url = m.group(1)
        kind = url.split(":")[1].lower() if url.lower().startswith("jdbc:") else "mongodb"
        host = port = None
        if kind == "oracle":
            mm = re.search(r"@(?://)?([A-Za-z0-9_.\-]+):(\d{1,5})", url) or re.search(
                r"HOST\s*=\s*([A-Za-z0-9_.\-]+).*?PORT\s*=\s*(\d{1,5})", url, re.I | re.S)
            if mm:
                host, port = mm.group(1), int(mm.group(2))
        elif kind == "sqlserver":
            mm = re.search(r"//([A-Za-z0-9_.\-]+)(?:\\[^:;]+)?(?::(\d{1,5}))?", url)
            if mm:
                host, port = mm.group(1), int(mm.group(2)) if mm.group(2) else None
        else:
            host, port = parse_host_port(url)
        if not host:
            continue
        port = port or _JDBC_DEFAULT_PORTS.get(kind)
        if (host, port) in seen:
            continue
        seen.add((host, port))
        refs.append({"type": "jdbc" if kind != "mongodb" else "mongodb", "host": host, "port": port,
                     "raw": mask_secrets(url[:200])})
        if len(refs) >= limit:
            break
    return refs


# ---- Windows only ------------------------------------------------------------------
def win_file_version(path: str | None) -> str | None:
    """File version resource of an executable (e.g. 15.0.4153.1)."""
    if not IS_WINDOWS or not path or not os.path.isfile(path):
        return None
    try:
        import ctypes
        from ctypes import wintypes

        ver = ctypes.WinDLL("version")
        size = ver.GetFileVersionInfoSizeW(path, None)
        if not size:
            return None
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(path, 0, size, buf):
            return None
        ptr, length = ctypes.c_void_p(), wintypes.UINT()
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(ptr), ctypes.byref(length)) or not ptr.value:
            return None

        class FixedInfo(ctypes.Structure):
            _fields_ = [(n, wintypes.DWORD) for n in (
                "sig", "struc", "file_ms", "file_ls", "prod_ms", "prod_ls", "mask", "flags", "os", "type",
                "subtype", "date_ms", "date_ls")]

        info = ctypes.cast(ptr, ctypes.POINTER(FixedInfo)).contents
        return f"{info.file_ms >> 16}.{info.file_ms & 0xFFFF}.{info.file_ls >> 16}.{info.file_ls & 0xFFFF}"
    except Exception:
        return None


def reg_values(root_path: str, view64: bool = True) -> dict:
    """All values of an HKLM registry key ({} when missing)."""
    if not IS_WINDOWS:
        return {}
    import winreg

    access = winreg.KEY_READ | (winreg.KEY_WOW64_64KEY if view64 else winreg.KEY_WOW64_32KEY)
    out = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root_path, 0, access) as key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                out[name] = value
                i += 1
    except OSError:
        return {}
    return out


def reg_subkeys(root_path: str, view64: bool = True) -> list[str]:
    if not IS_WINDOWS:
        return []
    import winreg

    access = winreg.KEY_READ | (winreg.KEY_WOW64_64KEY if view64 else winreg.KEY_WOW64_32KEY)
    out = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root_path, 0, access) as key:
            i = 0
            while True:
                try:
                    out.append(winreg.EnumKey(key, i))
                except OSError:
                    break
                i += 1
    except OSError:
        return []
    return out


def eprint(*args) -> None:
    print(*args, file=sys.stderr, flush=True)
