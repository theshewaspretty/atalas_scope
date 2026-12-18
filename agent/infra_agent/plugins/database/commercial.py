"""Commercial database detectors: Microsoft SQL Server, Tibero, Altibase, IBM Db2."""
from __future__ import annotations

import os
import re

from ...util import file_mtime_date, find_version, read_text, reg_values
from ..base import Context, Detector


class MsSqlDetector(Detector):
    kind = "database"
    name = "mssql"

    def detect(self, ctx: Context) -> list[dict]:
        return self._windows(ctx) if ctx.is_windows else self._linux(ctx)

    def _windows(self, ctx: Context) -> list[dict]:
        base = r"SOFTWARE\Microsoft\Microsoft SQL Server"
        out = []
        procs = ctx.find(names=("sqlservr",))
        for instance, inst_id in reg_values(f"{base}\\Instance Names\\SQL").items():
            setup = reg_values(f"{base}\\{inst_id}\\Setup")
            svc_name = "MSSQLSERVER" if instance.upper() == "MSSQLSERVER" else f"MSSQL${instance}"
            svc = ctx.service(svc_name)
            sql_path = str(setup.get("SQLPath") or "")
            proc = next((p for p in procs if p.get("exe") and sql_path and
                         os.path.normcase(p["exe"]).startswith(os.path.normcase(sql_path))), None)
            if proc is None and len(procs) == 1 and (svc or {}).get("status") == "running":
                proc = procs[0]
            item = self.base("mssql", "Microsoft SQL Server", "Microsoft", proc)
            item["detection_methods"] = ["registry"] + (["service"] if svc else []) + (["process"] if proc else [])
            # PatchLevel is the real build (after CUs); Version is the RTM/SP baseline
            item["version"] = str(setup.get("PatchLevel") or setup.get("Version") or "") or None
            item["version_source"] = "registry Setup\\PatchLevel" if setup.get("PatchLevel") else "registry Setup\\Version"
            item["edition"] = setup.get("Edition")
            tcp = reg_values(f"{base}\\{inst_id}\\MSSQLServer\\SuperSocketNetLib\\Tcp\\IPAll")
            port_text = str(tcp.get("TcpPort") or tcp.get("TcpDynamicPorts") or "").split(",")[0].strip()
            ports = ctx.ports_of(proc["pid"], False) if proc else []
            port = int(port_text) if port_text.isdigit() and port_text != "0" else (ports[0] if ports else None)
            item.update(
                instance_name=instance, port=port, ports=ports or ([port] if port else []), install_path=sql_path or None,
                data_path=setup.get("SQLDataRoot"), service_name=svc_name if svc else None,
                status=(svc or {}).get("status") or ("running" if proc else "installed"),
                run_user=(svc or {}).get("run_as") or item.get("run_user"), install_source="binary",
                instance_key=f"mssql:{instance}", patch_info=f"SP level {setup.get('SP')}" if setup.get("SP") is not None else None,
                listener={"tcp_port": tcp.get("TcpPort"), "tcp_dynamic_ports": tcp.get("TcpDynamicPorts")},
                install_date=file_mtime_date(sql_path),
            )
            out.append(item)
        return out

    def _linux(self, ctx: Context) -> list[dict]:
        procs = ctx.roots(ctx.find(names=("sqlservr",)))
        if not procs:
            return []
        p = procs[0]
        item = self.base("mssql", "Microsoft SQL Server", "Microsoft", p, install_path="/opt/mssql",
                         config_path="/var/opt/mssql/mssql.conf", instance_name="MSSQLSERVER", instance_key="mssql:MSSQLSERVER")
        pkg = ctx.package("mssql-server")
        if pkg:
            item["version"] = find_version(pkg.get("version"), r"(\d+\.\d+\.\d+\.\d+)")
            item["version_source"], item["install_source"] = "package", "os_package"
            self.method(item, "package")
        ports = ctx.ports_of(p["pid"])
        item["ports"], item["port"] = ports, (1433 if 1433 in ports else (ports[0] if ports else None))
        return [item]


class TiberoDetector(Detector):
    """Tibero. Version is read with ``tbboot -v`` (best effort)."""

    kind = "database"
    name = "tibero"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in ctx.roots(ctx.find(names=("tbsvr",))):
            env = ctx.env_of(p["pid"], "TB_HOME", "TB_SID")
            exe = p.get("exe")
            home = env.get("TB_HOME") or (os.path.dirname(os.path.dirname(exe)) if exe else None)
            sid = env.get("TB_SID")
            if not sid:
                m = re.search(r"-t\s+\S+\s+SVR_SID\s+(\S+)", " ".join(p.get("argv") or []))
                sid = m.group(1) if m else None
            if (home, sid) in seen:
                continue
            seen.add((home, sid))
            item = self.base("tibero", "Tibero", "TmaxTibero", p, install_path=home, sid=sid, instance_name=sid,
                             install_source="binary", instance_key=f"tibero:{sid or home}")
            tbboot = os.path.join(home, "bin", "tbboot") if home else None
            if tbboot and os.path.isfile(tbboot):
                banner = ctx.run([tbboot, "-v"], timeout=15) or ""
                m = re.search(r"Tibero\s+(\d+)\s*\(DB\s+([\d.]+)\s*([^)]*)\)", banner)
                if m:
                    item["version"], item["patch_info"] = m.group(2), m.group(3).strip() or None
                    item["version_source"] = "tbboot -v"
                    self.method(item, "binary_version")
                elif "tibero" in banner.lower():
                    item["version"], item["version_source"] = find_version(banner), "tbboot -v"
            conf = os.path.join(home, "config", f"{sid}.tip") if home and sid else None
            text = read_text(conf, 256 * 1024) if conf else None
            ports = ctx.ports_of(p["pid"])
            cfg = re.search(r"^\s*LISTENER_PORT\s*=\s*(\d+)", text or "", re.M)
            item.update(config_path=conf if text else None, ports=ports,
                        port=int(cfg.group(1)) if cfg else (ports[0] if ports else None), install_date=file_mtime_date(home))
            if text:
                self.method(item, "config")
            out.append(item)
        return out


class AltibaseDetector(Detector):
    """Altibase. Version is read with ``altibase -v`` (best effort)."""

    kind = "database"
    name = "altibase"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in ctx.roots(ctx.find(names=("altibase",))):
            env = ctx.env_of(p["pid"], "ALTIBASE_HOME")
            exe = p.get("exe")
            home = env.get("ALTIBASE_HOME") or (os.path.dirname(os.path.dirname(exe)) if exe else None)
            if home in seen:
                continue
            seen.add(home)
            item = self.base("altibase", "Altibase", "Altibase", p, install_path=home, install_source="binary",
                             instance_key=f"altibase:{home}")
            binary = exe or (os.path.join(home, "bin", "altibase") if home else None)
            if binary and os.path.isfile(binary):
                banner = ctx.run([binary, "-v"], timeout=15) or ""
                version = find_version(banner, r"version\s+(\d+\.\d+\.\d+(?:\.\d+){0,2})")
                if version:
                    item["version"], item["version_source"] = version, "altibase -v"
                    self.method(item, "binary_version")
            conf = os.path.join(home, "conf", "altibase.properties") if home else None
            text = read_text(conf, 512 * 1024) if conf else None
            ports = ctx.ports_of(p["pid"])
            cfg = re.search(r"^\s*PORT_NO\s*=\s*(\d+)", text or "", re.M)
            name = re.search(r"^\s*DB_NAME\s*=\s*(\S+)", text or "", re.M)
            item.update(config_path=conf if text else None, ports=ports, instance_name=name.group(1) if name else None,
                        port=int(cfg.group(1)) if cfg else (ports[0] if ports else None), install_date=file_mtime_date(home))
            if text:
                self.method(item, "config")
            out.append(item)
        return out


class Db2Detector(Detector):
    """IBM Db2. Version is read with the instance's own ``db2level`` (best effort)."""

    kind = "database"
    name = "db2"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in ctx.roots(ctx.find(names=("db2sysc", "db2syscs"))):
            instance = p.get("username") or ctx.env_of(p["pid"], "DB2INSTANCE").get("DB2INSTANCE")
            if instance and "\\" in instance:
                instance = ctx.env_of(p["pid"], "DB2INSTANCE").get("DB2INSTANCE") or "DB2"
            if instance in seen:
                continue
            seen.add(instance)
            exe = p.get("exe")
            item = self.base("db2", "IBM Db2", "IBM", p, instance_name=instance, install_source="binary",
                             instance_key=f"db2:{instance}")
            home = None
            candidates = []
            if ctx.is_windows:
                if exe:
                    home = os.path.dirname(os.path.dirname(exe))
                    candidates.append(os.path.join(os.path.dirname(exe), "db2level.exe"))
            else:
                sqllib = os.path.join(os.path.expanduser(f"~{instance}"), "sqllib") if instance else None
                if sqllib and os.path.isdir(sqllib):
                    candidates.append(os.path.join(sqllib, "bin", "db2level"))
                    item["config_path"] = sqllib
                if exe:
                    home = os.path.dirname(os.path.dirname(exe))
                    candidates.append(os.path.join(home, "bin", "db2level"))
            for tool in candidates:
                if os.path.isfile(tool):
                    banner = ctx.run([tool], timeout=20) or ""
                    version = find_version(banner, r'"DB2 v([\d.]+)"')
                    if version:
                        item["version"], item["version_source"] = version, "db2level"
                        fix = re.search(r'Fix ?Pack\s+"?(\w+)"?', banner, re.I)
                        item["patch_info"] = f"Fix Pack {fix.group(1)}" if fix else None
                        self.method(item, "binary_version")
                        break
            ports = ctx.ports_of(p["pid"])
            item.update(install_path=home, ports=ports, port=50000 if 50000 in ports else (ports[0] if ports else None),
                        install_date=file_mtime_date(home))
            out.append(item)
        return out
