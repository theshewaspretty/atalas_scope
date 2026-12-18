"""Messaging / cache detectors: Apache Kafka, RabbitMQ, Redis."""
from __future__ import annotations

import glob
import os
import re

from ...util import file_mtime_date, find_version, read_text, which
from ..base import Context, Detector


def _props(text: str | None) -> dict:
    out = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if line and not line.startswith(("#", ";")) and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


class KafkaDetector(Detector):
    name = "kafka"

    def detect(self, ctx: Context) -> list[dict]:
        out = []
        for p in ctx.find(cmd_contains=("kafka.Kafka",)):
            argv = p.get("argv") or []
            joined = " ".join(argv)
            conf = next((a for a in reversed(argv) if a.endswith(".properties")), None)
            if conf and not os.path.isabs(conf):
                cwd = ctx.cwd_of(p["pid"])
                conf = os.path.join(cwd, conf) if cwd else conf
            home = None
            m = re.search(r"-Dkafka\.logs\.dir=(\S+?)[/\\]logs", joined)
            if m:
                home = m.group(1)
            elif conf:
                home = os.path.dirname(os.path.dirname(conf))
            item = self.base("kafka", "Apache Kafka", "Apache Software Foundation", p, install_path=home,
                             install_source="binary", config_path=conf)
            version = find_version(joined, r"kafka_[\d.]+-(\d+\.\d+\.\d+)")
            source = "classpath jar name"
            if not version and home:
                for jar in glob.glob(os.path.join(home, "libs", "kafka_*.jar")):
                    version = find_version(os.path.basename(jar), r"kafka_[\d.]+-(\d+\.\d+\.\d+)")
                    if version:
                        source = "libs/kafka_*.jar"
                        break
            if version:
                item["version"], item["version_source"] = version, source
                self.method(item, "install_metadata")
            props = _props(read_text(conf, 512 * 1024)) if conf else {}
            refs = []
            if props:
                self.method(item, "config")
                for entry in (props.get("zookeeper.connect") or "").split(","):
                    host, _, port = entry.split("/")[0].partition(":")
                    if host:
                        refs.append({"type": "zookeeper", "host": host, "port": int(port) if port.isdigit() else 2181,
                                     "raw": f"zookeeper.connect={entry}"})
            item["references"] = refs
            item["config_summary"] = {k: props[k] for k in ("broker.id", "node.id", "process.roles", "listeners",
                                                            "advertised.listeners", "log.dirs") if k in props}
            item["ports"] = ctx.ports_of(p["pid"])
            item["install_date"] = file_mtime_date(home)
            out.append(item)
        return out


class RabbitMqDetector(Detector):
    name = "rabbitmq"

    def detect(self, ctx: Context) -> list[dict]:
        out = []
        procs = [p for p in ctx.find(names=("beam.smp", "beam", "erl")) if "rabbit" in " ".join(p.get("argv") or []).lower()]
        for p in procs[:1]:
            joined = " ".join(p.get("argv") or [])
            item = self.base("rabbitmq", "RabbitMQ", "Broadcom (VMware)", p)
            version = find_version(joined, r"rabbitmq[_-]server[-_](\d+\.\d+\.\d+)")
            source = "command line path"
            pkg = ctx.package("rabbitmq-server")
            if not version and pkg:
                version, source = find_version(pkg.get("version")), "package"
            if not version:
                sw = next((s for s in ctx.software if "rabbitmq" in str(s.get("name", "")).lower()), None)
                if sw:
                    version, source = sw.get("version"), "registry"
            if version:
                item["version"], item["version_source"] = version, source
                self.method(item, "install_metadata")
            m = re.search(r"(\S*rabbitmq[_-]server[-_][\d.]+)", joined)
            item["install_path"] = m.group(1) if m else ("/usr/lib/rabbitmq" if pkg else None)
            item["install_source"] = "os_package" if pkg else "binary"
            conf = next((c for c in ("/etc/rabbitmq/rabbitmq.conf", "/etc/rabbitmq/rabbitmq.config") if os.path.isfile(c)), None)
            item["config_path"] = conf
            if conf:
                self.method(item, "config")
                props = _props(read_text(conf, 256 * 1024))
                item["config_summary"] = {k: v for k, v in props.items()
                                          if k.startswith(("listeners.", "management.tcp", "cluster_formation.peer_discovery"))}
            svc = ctx.service("rabbitmq-server", "RabbitMQ")
            if svc:
                item["service_name"] = svc["name"]
                self.method(item, "service")
            item["ports"] = ctx.ports_of(p["pid"])
            out.append(item)
        return out


class RedisDetector(Detector):
    """Redis is reported both as middleware (cache role in the topology) and as a database instance."""

    name = "redis"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in ctx.find(names=("redis-server",)):
            argv = p.get("argv") or []
            exe = p.get("exe") or which("redis-server")
            ports = ctx.ports_of(p["pid"], False)
            m = re.search(r":(\d{2,5})\b", " ".join(argv[1:2]))
            port = int(m.group(1)) if m else (ports[0] if ports else None)
            if port in seen:
                continue
            seen.add(port)
            if "sentinel" in " ".join(argv).lower():
                continue
            item = self.base("redis", "Redis", "Redis", p, exe_path=exe, instance_key=f"redis:{port or 'default'}",
                             install_source=ctx.install_source(exe, "redis", "redis-server"))
            if exe:
                version = find_version(ctx.run([exe, "--version"], timeout=10), r"v=(\d+\.\d+\.\d+)")
                if version:
                    item["version"], item["version_source"] = version, "redis-server --version"
                    self.method(item, "binary_version")
                item["install_path"] = os.path.dirname(exe)
            conf = next((a for a in argv[1:] if a.endswith(".conf")), None) or next(
                (c for c in ("/etc/redis/redis.conf", "/etc/redis.conf", f"/etc/redis/{port}.conf") if os.path.isfile(c)), None)
            item["config_path"] = conf
            text = read_text(conf, 512 * 1024) if conf else None
            if text:
                self.method(item, "config")
                cfg = {}
                for line in text.splitlines():
                    parts = line.strip().split(None, 1)
                    if len(parts) == 2 and not parts[0].startswith("#"):
                        cfg[parts[0].lower()] = parts[1]
                # only the fact that a password is configured is reported, never its value
                item["config_summary"] = {
                    "bind": cfg.get("bind"), "port": cfg.get("port"), "protected-mode": cfg.get("protected-mode"),
                    "requirepass_set": "requirepass" in cfg, "maxmemory": cfg.get("maxmemory"),
                    "tls-port": cfg.get("tls-port"),
                }
            item["ports"] = ports or ([port] if port else [])
            svc = ctx.service("redis", "redis-server")
            if svc:
                item["service_name"] = svc["name"]
                self.method(item, "service")
            out.append(item)
            db_item = {k: v for k, v in item.items() if k not in ("references", "config_summary")}
            db_item.update(_kind="database", port=port, instance_name=str(port) if port else None,
                           detection_methods=list(item["detection_methods"]))
            out.append(db_item)
        return out
