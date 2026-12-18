"""Oracle Database detector.

Uses processes (ora_pmon_<SID> / oracle.exe), Windows services and registry,
/etc/oratab and files of the Oracle home. It never logs in to the database:
no account, password or SQL is involved.
"""
from __future__ import annotations

import os
import re

from ...util import file_mtime_date, find_version, read_text, reg_subkeys, reg_values, win_file_version
from ..base import Context, Detector

_EDITIONS = {"express": "Express Edition (XE)", "enterprise": "Enterprise Edition", "standard": "Standard Edition"}


class OracleDetector(Detector):
    kind = "database"
    name = "oracle_database"

    def detect(self, ctx: Context) -> list[dict]:
        instances = self._windows(ctx) if ctx.is_windows else self._linux(ctx)
        listener = self._listener(ctx)
        out = []
        for inst in instances:
            home = inst.get("install_path")
            methods = inst.pop("detection_methods", [])
            item = self.base("oracle_database", "Oracle Database", "Oracle", inst.pop("_proc", None), **inst)
            for name in methods:
                self.method(item, name)
            version, source = self._version(ctx, home, item.get("exe_path"))
            if version:
                item["version"], item["version_source"] = version, source
                self.method(item, "binary_version" if "sqlplus" in source or "file version" in source else "install_metadata")
            if home:
                item["install_date"] = file_mtime_date(home)
                spfile = [os.path.join(home, d, f"spfile{item.get('sid')}.ora") for d in ("dbs", "database")]
                tns = os.path.join(home, "network", "admin", "listener.ora")
                item["config_path"] = next((p for p in spfile if os.path.isfile(p)), None) or (tns if os.path.isfile(tns) else None)
                comps = read_text(os.path.join(home, "inventory", "ContentsXML", "comps.xml"), 2 * 1024 * 1024)
                patches = re.findall(r'<PATCH NAME="[^"]*" VER="([^"]+)"', comps or "")[:5] if comps else []
                item["patch_info"] = ", ".join(patches) or None
            if listener:
                item["listener"] = listener
                item["ports"] = listener.get("ports") or []
                item["port"] = (listener.get("ports") or [None])[0]
            out.append(item)
        return out

    # ---- version: sqlplus banner, then install metadata, then the executable's version resource
    def _version(self, ctx: Context, home: str | None, exe: str | None) -> tuple[str | None, str]:
        if home:
            sqlplus = os.path.join(home, "bin", "sqlplus.exe" if ctx.is_windows else "sqlplus")
            if os.path.isfile(sqlplus):
                banner = ctx.run([sqlplus, "-V"], timeout=20) or ""
                version = find_version(banner, r"Version\s+(\d+\.\d+\.\d+\.\d+\.\d+)") or find_version(
                    banner, r"Release\s+(\d+\.\d+\.\d+\.\d+\.\d+)")
                if version:
                    return version, "sqlplus -V"
            comps = read_text(os.path.join(home, "inventory", "ContentsXML", "comps.xml"), 2 * 1024 * 1024)
            version = find_version(comps, r'<COMP NAME="oracle\.server" VER="([\d.]+)"')
            if version:
                return version, "inventory/ContentsXML/comps.xml"
        version = win_file_version(exe)
        return (version, "oracle.exe file version") if version else (None, "")

    def _windows(self, ctx: Context) -> list[dict]:
        homes = {}
        for sub in reg_subkeys(r"SOFTWARE\ORACLE"):
            if sub.upper().startswith("KEY_"):
                v = reg_values(f"SOFTWARE\\ORACLE\\{sub}")
                if v.get("ORACLE_HOME"):
                    homes[os.path.normcase(str(v["ORACLE_HOME"]))] = v
        procs = {os.path.normcase(os.path.dirname(os.path.dirname(p["exe"]))): p
                 for p in ctx.find(names=("oracle",)) if p.get("exe")}
        out = []
        for svc in ctx.services:
            name = str(svc.get("name") or "")
            if not name.lower().startswith("oracleservice"):
                continue
            sid = name[len("OracleService"):]
            binpath = str(svc.get("exe_path") or "")
            m = re.match(r'\s*"?([^"]+?oracle\.exe)"?', binpath, re.I)
            exe = m.group(1) if m else None
            home = os.path.dirname(os.path.dirname(exe)) if exe else None
            reg = homes.get(os.path.normcase(home)) if home else None
            if reg:
                home = str(reg["ORACLE_HOME"])
            proc = procs.get(os.path.normcase(home)) if home else None
            bundle = str((reg or {}).get("ORACLE_BUNDLE_NAME") or "").lower()
            out.append({
                "_proc": proc if svc.get("status") == "running" else None,
                "sid": sid, "instance_name": sid, "install_path": home, "exe_path": (proc or {}).get("exe") or exe,
                "service_name": name, "status": svc.get("status") or "unknown", "run_user": svc.get("run_as"),
                "edition": _EDITIONS.get(bundle) or (reg or {}).get("ORACLE_BUNDLE_NAME"),
                "install_source": "binary", "instance_key": f"oracle:{sid}",
                "detection_methods": ["service"] + (["registry"] if reg else []),
            })
        return out

    def _linux(self, ctx: Context) -> list[dict]:
        oratab = {}
        for line in (read_text("/etc/oratab") or "").splitlines():
            if line.strip() and not line.startswith("#"):
                f = line.split(":")
                if len(f) >= 2:
                    oratab[f[0]] = f[1]
        out, seen = [], set()
        for p in ctx.find(name_regex=r"^ora_pmon_"):
            title = (p.get("argv") or [p.get("name") or ""])[0]
            sid = title.split("ora_pmon_", 1)[-1].strip() or (p.get("name") or "")[9:]
            if not sid or sid in seen:
                continue
            seen.add(sid)
            env = ctx.env_of(p["pid"], "ORACLE_HOME")
            exe = p.get("exe")
            home = env.get("ORACLE_HOME") or oratab.get(sid) or (os.path.dirname(os.path.dirname(exe)) if exe else None)
            methods = ["oratab"] if sid in oratab else []
            out.append({"_proc": p, "sid": sid, "instance_name": sid, "install_path": home, "install_source": "binary",
                        "instance_key": f"oracle:{sid}", "detection_methods": methods})
        for sid, home in oratab.items():  # registered but not running
            if sid not in seen and sid not in ("*", "+ASM") and not sid.startswith("+"):
                out.append({"sid": sid, "instance_name": sid, "install_path": home, "install_source": "binary",
                            "status": "stopped", "instance_key": f"oracle:{sid}", "detection_methods": ["oratab"]})
        return out

    def _listener(self, ctx: Context) -> dict | None:
        procs = ctx.find(names=("tnslsnr",))
        if not procs:
            return None
        p = procs[0]
        argv = p.get("argv") or []
        name = argv[1] if len(argv) > 1 and not argv[1].startswith("-") else "LISTENER"
        ports = [port for port in ctx.ports_of(p["pid"], False)]
        svc = ctx.service(contains="tnslistener")
        return {"name": name, "status": "running", "ports": ports, "pid": p["pid"], "exe": p.get("exe"),
                "service_name": svc["name"] if svc else None}
