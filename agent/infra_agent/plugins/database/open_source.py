"""Open-source database detectors: MySQL / MariaDB, PostgreSQL, MongoDB.

Versions come from the server binary's own ``--version`` output; the databases are never connected to.
"""
from __future__ import annotations

import os
import re

from ...util import arg_value, file_mtime_date, find_version, read_text, which
from ..base import Context, Detector


def _ini_value(text: str | None, key: str) -> str | None:
    m = re.search(rf"^\s*{re.escape(key)}\s*[=:]\s*\"?([^\"\r\n#]+)\"?", text or "", re.M | re.I)
    return m.group(1).strip() if m else None


def _exe_from_binpath(binpath: str | None, marker: str) -> str | None:
    m = re.match(r'\s*"([^"]+)"|\s*(\S+)', binpath or "")
    exe = (m.group(1) or m.group(2)) if m else None
    return exe if exe and marker in os.path.basename(exe).lower() else None


class MySqlDetector(Detector):
    """MySQL and MariaDB (told apart by the server banner)."""

    kind = "database"
    name = "mysql_mariadb"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        candidates = [(p, p.get("exe") or which("mysqld") or which("mariadbd"), p.get("argv") or [], None)
                      for p in ctx.roots(ctx.find(names=("mysqld", "mariadbd")))]
        if ctx.is_windows:  # installed services, including stopped ones
            running = {os.path.normcase(c[1]) for c in candidates if c[1]}
            for svc in ctx.services:
                exe = _exe_from_binpath(svc.get("exe_path"), "mysqld") or _exe_from_binpath(svc.get("exe_path"), "mariadbd")
                if exe and os.path.normcase(exe) not in running:
                    candidates.append((None, exe, re.findall(r'(?:[^\s"]+|"[^"]*")+', svc.get("exe_path") or ""), svc))
        for proc, exe, argv, svc in candidates:
            if not exe or os.path.normcase(exe) in seen:
                continue
            seen.add(os.path.normcase(exe))
            banner = ctx.run([exe, "--version"], timeout=15) or ""
            is_maria = "mariadb" in banner.lower() or "mariadb" in os.path.basename(exe).lower()
            product, display, vendor = ("mariadb", "MariaDB", "MariaDB Foundation") if is_maria else ("mysql", "MySQL", "Oracle")
            item = self.base(product, display, vendor, proc, exe_path=exe)
            version = find_version(banner, r"Ver\s+(\d+\.\d+\.\d+)")
            if version:
                item["version"], item["version_source"] = version, f"{os.path.basename(exe)} --version"
                self.method(item, "binary_version")
            edition = re.search(r"\(([^)]*(?:Community|Enterprise|Commercial)[^)]*)\)", banner)
            item["edition"] = edition.group(1).strip() if edition else None
            args = [a.replace('"', "") for a in argv]
            conf = arg_value(args, "--defaults-file") or next(
                (c for c in ("/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/mysql/mysql.conf.d/mysqld.cnf") if os.path.isfile(c)), None)
            conf = conf.strip('"') if conf else None
            text = read_text(conf, 512 * 1024) if conf else None
            ports = ctx.ports_of(proc["pid"]) if proc else []
            cfg_port = _ini_value(text, "port")
            port = next((p for p in ports if p == 3306), None) or (int(cfg_port) if cfg_port and cfg_port.isdigit() else None) or (
                ports[0] if ports else None)
            home = os.path.dirname(os.path.dirname(exe))
            item.update(
                install_path=home, config_path=conf, port=port, ports=ports,
                data_path=arg_value(args, "--datadir") or _ini_value(text, "datadir"),
                install_source=ctx.install_source(exe, "mysql-server", "mysql-community-server", "mariadb-server", "MariaDB-server"),
                instance_key=f"{product}:{port or home}", install_date=file_mtime_date(home),
            )
            if text:
                self.method(item, "config")
            svc = svc or ctx.service("mysqld", "mysql", "mariadb", contains="mysql")
            if svc:
                item["service_name"] = svc["name"]
                item["instance_name"] = svc["name"] if ctx.is_windows else None
                self.method(item, "service")
                if not proc:
                    item["status"] = svc.get("status") or "stopped"
                    item["run_user"] = svc.get("run_as")
            out.append(item)
        return out


class PostgresDetector(Detector):
    kind = "database"
    name = "postgresql"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in ctx.roots(ctx.find(names=("postgres", "postmaster"))):
            argv = p.get("argv") or []
            exe = p.get("exe") or which("postgres")
            data = arg_value(argv, "-D") or ctx.env_of(p["pid"], "PGDATA").get("PGDATA")
            if not exe or (exe, data) in seen:
                continue
            seen.add((exe, data))
            item = self.base("postgresql", "PostgreSQL", "PostgreSQL Global Development Group", p, exe_path=exe)
            version = find_version(ctx.run([exe, "--version"], timeout=15), r"PostgreSQL\)\s+(\d+(?:\.\d+){1,2})")
            source = "postgres --version"
            if not version and data:
                version, source = find_version(read_text(os.path.join(data, "PG_VERSION"), 64), r"(\d+(?:\.\d+)?)"), "PG_VERSION"
            if version:
                item["version"], item["version_source"] = version, source
                self.method(item, "binary_version")
            conf = None
            for a in argv:
                m = re.match(r"(?:-c\s*)?config_file=(.+)", a)
                if m:
                    conf = m.group(1)
            conf = conf or (os.path.join(data, "postgresql.conf") if data else None)
            text = read_text(conf, 512 * 1024) if conf else None
            ports = ctx.ports_of(p["pid"])
            cfg_port = _ini_value(text, "port")
            port = next((x for x in ports if x == 5432), None) or (int(cfg_port) if cfg_port and cfg_port.isdigit() else None) or (
                ports[0] if ports else None)
            home = os.path.dirname(os.path.dirname(exe))
            item.update(install_path=home, config_path=conf, data_path=data, port=port, ports=ports,
                        install_source=ctx.install_source(exe, "postgresql-server", "postgresql"),
                        instance_key=f"postgresql:{data or port or home}", install_date=file_mtime_date(home))
            if text:
                self.method(item, "config")
                item["listener"] = {"listen_addresses": _ini_value(text, "listen_addresses"), "ssl": _ini_value(text, "ssl")}
            svc = ctx.service(contains="postgresql")
            if svc:
                item["service_name"] = svc["name"]
                self.method(item, "service")
            out.append(item)
        return out


class MongoDetector(Detector):
    kind = "database"
    name = "mongodb"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in ctx.find(names=("mongod",)):
            argv = p.get("argv") or []
            exe = p.get("exe") or which("mongod")
            conf = arg_value(argv, "-f", "--config") or next((c for c in ("/etc/mongod.conf",) if os.path.isfile(c)), None)
            ports = ctx.ports_of(p["pid"], False)
            port_arg = arg_value(argv, "--port")
            port = int(port_arg) if port_arg and port_arg.isdigit() else (ports[0] if ports else None)
            if not exe or port in seen:
                continue
            seen.add(port)
            item = self.base("mongodb", "MongoDB", "MongoDB Inc.", p, exe_path=exe)
            banner = ctx.run([exe, "--version"], timeout=15) or ""
            version = find_version(banner, r"db version v(\d+\.\d+\.\d+)")
            if version:
                item["version"], item["version_source"] = version, "mongod --version"
                self.method(item, "binary_version")
            item["edition"] = "Enterprise" if "enterprise" in banner.lower() else "Community"
            text = read_text(conf, 256 * 1024) if conf else None
            if text:
                self.method(item, "config")
                item["listener"] = {"bindIp": _ini_value(text, "bindIp"),
                                    "authorization": _ini_value(text, "authorization") or "not configured"}
            item.update(install_path=os.path.dirname(exe), config_path=conf, port=port, ports=ports,
                        data_path=arg_value(argv, "--dbpath") or _ini_value(text, "dbPath"),
                        install_source=ctx.install_source(exe, "mongodb-org-server", "mongodb-server"),
                        instance_key=f"mongodb:{port or 'default'}")
            svc = ctx.service("mongod", "MongoDB")
            if svc:
                item["service_name"] = svc["name"]
                self.method(item, "service")
            out.append(item)
        return out
