"""Java application server detectors: Tomcat, JBoss EAP / WildFly, WebLogic, WebSphere, JEUS.

All of them are found from the JVM command line (main class / -D properties);
versions are read from the installation's own metadata files, never from the network.
"""
from __future__ import annotations

import glob
import os
import re

from ...util import arg_value, file_mtime_date, find_version, jdbc_refs, jvm_prop, read_text, read_zip_member
from ..base import Context, Detector


def _java(ctx: Context, *markers: str) -> list[dict]:
    """JVM processes whose command line carries one of the markers (main class / -D property)."""
    return ctx.find(cmd_contains=markers)


def _jvm_summary(argv: list[str]) -> dict:
    out = {}
    for a in argv:
        if a.startswith("-Xmx"):
            out["jvm_xmx"] = a[4:]
        elif a.startswith("-Xms"):
            out["jvm_xms"] = a[4:]
    return out


def _refs_from(files: list[str]) -> list[dict]:
    refs, seen = [], set()
    for f in files[:40]:
        for r in jdbc_refs(read_text(f, 1024 * 1024)):
            if (r["host"], r["port"]) not in seen:
                seen.add((r["host"], r["port"]))
                refs.append(r)
    return refs


class TomcatDetector(Detector):
    name = "tomcat"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in _java(ctx, "org.apache.catalina.startup.Bootstrap"):
            argv = p.get("argv") or []
            home = jvm_prop(argv, "catalina.home")
            base = jvm_prop(argv, "catalina.base") or home
            if not home or base in seen:
                continue
            seen.add(base)
            item = self.base("tomcat", "Apache Tomcat", "Apache Software Foundation", p, install_path=home,
                             install_source=ctx.install_source(home, "tomcat", "tomcat9", "tomcat10"),
                             instance_key=f"tomcat:{base}")
            info = read_zip_member(os.path.join(home, "lib", "catalina.jar"), "org/apache/catalina/util/ServerInfo.properties")
            version = find_version(info, r"server\.info=Apache Tomcat/(\d+\.\d+\.\d+)")
            source = "catalina.jar ServerInfo.properties"
            if not version:
                version = find_version(read_text(os.path.join(home, "RELEASE-NOTES"), 8192), r"Apache Tomcat Version (\d+\.\d+\.\d+)")
                source = "RELEASE-NOTES"
            if version:
                item["version"], item["version_source"] = version, source
                self.method(item, "install_metadata")
            conf = os.path.join(base, "conf", "server.xml")
            item["config_path"] = conf
            text = read_text(conf, 1024 * 1024)
            connectors = []
            if text:
                self.method(item, "config")
                body = re.sub(r"<!--.*?-->", "", text, flags=re.S)
                connectors = sorted({int(x) for x in re.findall(r"<Connector\b[^>]*?\bport=\"(\d+)\"", body, re.S)})
            item["ports"] = ctx.ports_of(p["pid"]) or connectors
            item["config_summary"] = {"catalina_base": base, "connector_ports": connectors, **_jvm_summary(argv)}
            item["references"] = _refs_from(
                [conf, os.path.join(base, "conf", "context.xml")] + glob.glob(os.path.join(base, "conf", "Catalina", "*", "*.xml"))
            )
            svc = ctx.service(contains="tomcat")
            if svc:
                item["service_name"] = svc["name"]
                self.method(item, "service")
            item["install_date"] = file_mtime_date(home)
            out.append(item)
        return out


class JBossDetector(Detector):
    """JBoss EAP and WildFly (same runtime; told apart by the product manifest)."""

    name = "jboss_wildfly"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in _java(ctx, "jboss-modules.jar"):
            argv = p.get("argv") or []
            joined = " ".join(argv)
            home = jvm_prop(argv, "jboss.home.dir")
            if not home or not any(m in joined for m in ("org.jboss.as.standalone", "org.jboss.as.host-controller", "org.jboss.as.server")):
                continue
            base = jvm_prop(argv, "jboss.server.base.dir") or os.path.join(home, "standalone")
            if base in seen:
                continue
            seen.add(base)
            name = version = None
            for mf in glob.glob(os.path.join(home, "modules", "system", "layers", "base", "org", "jboss", "as", "product", "*", "dir", "META-INF", "MANIFEST.MF")):
                text = read_text(mf, 8192) or ""
                n = re.search(r"JBoss-Product-Release-Name:\s*(.+)", text)
                v = re.search(r"JBoss-Product-Release-Version:\s*(\S+)", text)
                if v:
                    name, version, source = (n.group(1).strip() if n else None), v.group(1), "product MANIFEST.MF"
                    break
            if not version:
                text = read_text(os.path.join(home, "version.txt"), 4096) or ""
                version, name, source = find_version(text, r"Version\s+(\d+\.\d+\.\d+)"), text.strip()[:80] or None, "version.txt"
            is_eap = "eap" in (name or "").lower() or "enterprise application platform" in (name or "").lower()
            product, display = ("jboss_eap", "JBoss EAP") if is_eap else ("wildfly", "WildFly")
            item = self.base(product, display, "Red Hat", p, install_path=home, install_source="binary",
                             instance_key=f"{product}:{base}")
            if version:
                m = re.match(r"(\d+(?:\.\d+){1,3})(?:[.\-](\w+))?", version)
                item["version"] = m.group(1) if m else version
                item["edition"] = m.group(2) if m and m.group(2) else None
                item["version_source"] = source
                self.method(item, "install_metadata")
            cfg_name = arg_value(argv, "-c", "--server-config") or "standalone.xml"
            conf = os.path.join(base, "configuration", cfg_name)
            item["config_path"] = conf if os.path.isfile(conf) else os.path.join(base, "configuration")
            item["ports"] = ctx.ports_of(p["pid"])
            item["config_summary"] = {"server_base_dir": base, "mode": "domain" if "host-controller" in joined else "standalone",
                                      **_jvm_summary(argv)}
            if os.path.isfile(conf):
                self.method(item, "config")
                item["references"] = _refs_from([conf])
            item["install_date"] = file_mtime_date(home)
            out.append(item)
        return out


class WebLogicDetector(Detector):
    name = "weblogic"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in _java(ctx, "weblogic.Server"):
            argv = p.get("argv") or []
            server_name = jvm_prop(argv, "weblogic.Name") or "server"
            wl_home = jvm_prop(argv, "weblogic.home") or jvm_prop(argv, "wls.home") or jvm_prop(argv, "platform.home")
            domain = jvm_prop(argv, "domain.home") or jvm_prop(argv, "weblogic.RootDirectory") or ctx.cwd_of(p["pid"])
            key = (domain, server_name)
            if key in seen:
                continue
            seen.add(key)
            item = self.base("weblogic", "Oracle WebLogic Server", "Oracle", p, install_path=wl_home, install_source="binary",
                             instance_key=f"weblogic:{domain}:{server_name}")
            version = source = None
            if wl_home:
                probe = wl_home
                for _ in range(4):  # walk up to the Oracle (middleware) home that holds inventory/registry.xml
                    reg = os.path.join(probe, "inventory", "registry.xml")
                    if os.path.isfile(reg):
                        version = find_version(read_text(reg, 512 * 1024), r'name="WebLogic Server"\s+version="([\d.]+)"')
                        source = "inventory/registry.xml"
                        break
                    probe = os.path.dirname(probe)
            conf = os.path.join(domain, "config", "config.xml") if domain else None
            text = read_text(conf, 2 * 1024 * 1024) if conf else None
            if not version and text:
                version, source = find_version(text, r"<domain-version>([\d.]+)</domain-version>"), "config.xml domain-version"
            if version:
                item["version"], item["version_source"] = version, source
                self.method(item, "install_metadata")
            item["config_path"] = conf
            item["ports"] = ctx.ports_of(p["pid"])
            item["config_summary"] = {"server_name": server_name, "domain_home": domain, **_jvm_summary(argv)}
            if text:
                self.method(item, "config")
                item["references"] = _refs_from(glob.glob(os.path.join(domain, "config", "jdbc", "*.xml")))
            item["install_date"] = file_mtime_date(wl_home)
            out.append(item)
        return out


class WebSphereDetector(Detector):
    """IBM WebSphere Application Server (traditional) and WebSphere Liberty."""

    name = "websphere"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in _java(ctx, "com.ibm.ws.runtime.WsServer"):
            argv = p.get("argv") or []
            root = jvm_prop(argv, "was.install.root")
            profile = jvm_prop(argv, "user.install.root")
            server = argv[-1] if argv else "server"
            key = (profile or root, server)
            if not root or key in seen:
                continue
            seen.add(key)
            item = self.base("websphere", "IBM WebSphere Application Server", "IBM", p, install_path=root,
                             install_source="binary", edition="traditional", instance_key=f"websphere:{profile or root}:{server}")
            for prod in glob.glob(os.path.join(root, "properties", "version", "*.product")):
                version = find_version(read_text(prod, 65536), r"<version>([\d.]+)</version>")
                if version:
                    item["version"], item["version_source"] = version, f"properties/version/{os.path.basename(prod)}"
                    self.method(item, "install_metadata")
                    if os.path.basename(prod).upper().startswith("ND"):
                        item["edition"] = "traditional ND"
                    break
            item["config_path"] = os.path.join(profile, "config") if profile else None
            item["ports"] = ctx.ports_of(p["pid"])
            item["config_summary"] = {"profile": profile, "server_name": server, **_jvm_summary(argv)}
            item["install_date"] = file_mtime_date(root)
            out.append(item)
        for p in _java(ctx, "ws-server.jar"):
            argv = p.get("argv") or []
            jar = next((a for a in argv if a.endswith("ws-server.jar")), None)
            wlp = os.path.dirname(os.path.dirname(os.path.dirname(jar))) if jar and os.path.isabs(jar) else None
            server = argv[-1] if argv else "defaultServer"
            key = (wlp, server)
            if key in seen:
                continue
            seen.add(key)
            item = self.base("websphere", "IBM WebSphere Liberty", "IBM", p, install_path=wlp, install_source="binary",
                             edition="Liberty", instance_key=f"websphere-liberty:{wlp}:{server}")
            if wlp:
                props = read_text(os.path.join(wlp, "lib", "versions", "WebSphereApplicationServer.properties"), 8192)
                version = find_version(props, r"com\.ibm\.websphere\.productVersion=([\d.]+)")
                if version:
                    item["version"], item["version_source"] = version, "lib/versions/WebSphereApplicationServer.properties"
                    self.method(item, "install_metadata")
                conf = os.path.join(wlp, "usr", "servers", server, "server.xml")
                if os.path.isfile(conf):
                    item["config_path"] = conf
                    self.method(item, "config")
                    item["references"] = _refs_from([conf])
            item["ports"] = ctx.ports_of(p["pid"])
            item["config_summary"] = {"server_name": server, **_jvm_summary(argv)}
            out.append(item)
        return out


class JeusDetector(Detector):
    """TmaxSoft JEUS. The version comes from the JEUS jar manifest when present (best effort)."""

    name = "jeus"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in _java(ctx, "-Djeus.home=", "jeus.server.", "jeus.launcher."):
            argv = p.get("argv") or []
            home = jvm_prop(argv, "jeus.home") or ctx.env_of(p["pid"], "JEUS_HOME").get("JEUS_HOME")
            if not home:
                continue
            server = arg_value(argv, "-server") or jvm_prop(argv, "jeus.server.name") or "adminServer"
            domain = arg_value(argv, "-domain") or jvm_prop(argv, "jeus.domain.name")
            key = (home, domain, server)
            if key in seen:
                continue
            seen.add(key)
            item = self.base("jeus", "TmaxSoft JEUS", "TmaxSoft", p, install_path=home, install_source="binary",
                             instance_key=f"jeus:{home}:{domain}:{server}")
            for jar in ("jeus.jar", "jeus-launcher.jar", "bootstrap.jar"):
                manifest = read_zip_member(os.path.join(home, "lib", "system", jar), "META-INF/MANIFEST.MF")
                version = find_version(manifest, r"(?:Implementation|Specification)-Version:\s*(\d+(?:\.\d+){0,3})")
                if version:
                    item["version"], item["version_source"] = version, f"lib/system/{jar} MANIFEST"
                    self.method(item, "install_metadata")
                    break
            conf = os.path.join(home, "domains", domain, "config", "domain.xml") if domain else None
            if conf and os.path.isfile(conf):
                item["config_path"] = conf
                self.method(item, "config")
                item["references"] = _refs_from([conf])
            item["ports"] = ctx.ports_of(p["pid"])
            item["config_summary"] = {"domain": domain, "server_name": server, **_jvm_summary(argv)}
            item["install_date"] = file_mtime_date(home)
            out.append(item)
        return out
