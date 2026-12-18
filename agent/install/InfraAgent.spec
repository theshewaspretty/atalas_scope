# -*- mode: python ; coding: utf-8 -*-
# Build:  .\agent\install\build_windows_exe.ps1
#
# Conda builds need OpenSSL DLLs from Library\bin next to the frozen exe.
# GitHub Actions (python.org builds) usually work without the extra binaries.
import os
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

hidden = collect_submodules("infra_agent")

extra_bins = []
prefix = Path(sys.prefix)
candidates = [
    prefix / "Library" / "bin" / "libssl-3-x64.dll",
    prefix / "Library" / "bin" / "libcrypto-3-x64.dll",
    prefix / "Library" / "bin" / "ffi-8.dll",
    prefix / "Library" / "bin" / "ffi-7.dll",
    prefix / "Library" / "bin" / "ffi.dll",
    # Official embeds / alternate layouts
    prefix / "DLLs" / "libssl-3.dll",
    prefix / "DLLs" / "libcrypto-3.dll",
]
for p in candidates:
    if p.is_file():
        extra_bins.append((str(p), "."))

# Also search PATH for openssl DLLs (python.org + OpenSSL installs)
for name in ("libssl-3-x64.dll", "libcrypto-3-x64.dll", "libssl-3.dll", "libcrypto-3.dll"):
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        cand = Path(folder) / name
        if cand.is_file() and not any(Path(b[0]).name == name for b in extra_bins):
            extra_bins.append((str(cand), "."))
            break

a = Analysis(
    ["entry.py"],
    pathex=[".."],
    binaries=extra_bins,
    datas=[],
    hiddenimports=hidden + ["psutil", "ssl", "_ssl"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="InfraAgent",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,  # keep OpenSSL DLLs intact
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
