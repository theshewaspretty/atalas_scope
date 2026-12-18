"""Web server detectors: Apache HTTP Server, Nginx, Microsoft IIS, TmaxSoft WebtoB."""
from __future__ import annotations

import glob
import os
import re

from ...util import file_mtime_date, find_version, parse_host_port, read_text, reg_values, which
from ..base import Context, Detector


def _conf_files(main: str | None, patterns: list[str], limit: int = 60) -> list[str]:
    files = [main] if main and os.path.isfile(main) else []
    for pat in patterns:
        for f in sorted(glob.glob(pat)):
            if os.path.isfile(f) and f not in files:
                files.append(f)
            if len(files) >= limit:
                return files
    return files


def _strip_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


class ApacheDetector(Detector):
    name = "apache_httpd"

    def detect(self, ctx: Context) -> list[dict]:
        out = []
        procs = ctx.roots(ctx.find(names=("httpd", "apache2", "apache")))
        seen = set()
        for p in procs:
            exe = p.get("exe") or which("httpd") or which("apache2")
            if not exe or exe in seen:
                continue
            banner = ctx.run([exe, "-v"], timeout=10) or ""
            if "Apache" not in banner:
                continue
            seen.add(exe)
            item = self.base("apache_httpd", "Apache HTTP Server", "Apache Software Foundation", p, exe_path=exe)
            item["version"] = find_version(banner, r"Apache/(\d+\.\d+\.\d+)")
            item["version_source"] = "httpd -v"
            self.method(item, "binary_version")
            build = ctx.run([exe, "-V"], timeout=10) or ""
            root = re.search(r'HTTPD_ROOT="([^"]+)"', build)
            conf = re.search(r'SERVER_CONFIG_FILE="([^"]+)"', build)
            argv = p.get("argv") or []
            root_dir = next((argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-d"), None) or (root.group(1) if root else None)
            conf_path = next((argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-f"), None) or (conf.group(1) if conf else None)
            if conf_path and root_dir and not os.path.isabs(conf_path):
                conf_path = os.path.join(root_dir, conf_path)
            if not conf_path or not os.path.isfile(conf_path):
                conf_path = next((c for c in ("/etc/httpd/conf/httpd.conf", "/etc/apache2/apache2.conf",
                                              "/usr/local/apache2/conf/httpd.conf") if os.path.isfile(c)), conf_path)
            root_dir = root_dir or (os.path.dirname(os.path.dirname(conf_path)) if conf_path else None)
            item.update(install_path=root_dir, config_path=conf_path, ports=ctx.ports_of(p["pid"]),
                        install_source=ctx.install_source(exe, "httpd", "apache2"),
                        install_date=file_mtime_date(root_dir))
            svc = ctx.service("httpd", "apache2", "apache2.4", contains="apache")
            if svc:
                item["service_name"] = svc["name"]
                self.method(item, "service")
            self._config(item, conf_path, root_dir)
            out.append(item)
        if not out:
            pkg = ctx.package("httpd", "apache2")
            if pkg:
                item = self.base("apache_httpd", "Apache HTTP Server", "Apache Software Foundation",
                                 version=pkg.get("version"), version_source="package", install_source="os_package",
                                 status="stopped")
                self.method(item, "package")
                out.append(item)
        return out

    def _config(self, item: dict, conf: str | None, root: str | None) -> None:
        if not conf:
            return
        base = os.path.dirname(conf)
        files = _conf_files(conf, [
            os.path.join(base, "..", "conf.d", "*.conf"), os.path.join(base, "conf.d", "*.conf"),
            os.path.join(base, "sites-enabled", "*"), os.path.join(base, "conf-enabled", "*.conf"),
            os.path.join(base, "extra", "*.conf"), os.path.join(base, "ports.conf"),
        ])
        listen, names, refs, seen = [], [], [], set()
        for f in files:
            text = _strip_comments(read_text(f, 512 * 1024) or "")
            listen += re.findall(r"^\s*Listen\s+(\S+)", text, re.M | re.I)
            names += re.findall(r"^\s*ServerName\s+(\S+)", text, re.M | re.I)
            for m in re.finditer(r"^\s*(ProxyPass(?:Match)?|BalancerMember|ProxyPassReverse)\s+(.+)$", text, re.M | re.I):
                if m.group(1).lower() == "proxypassreverse":
                    continue
                target = re.search(r"((?:https?|ajp|wss?|fcgi)://\S+)", m.group(2))
                if not target:
                    continue
                host, port = parse_host_port(target.group(1))
                if not host or (host, port) in seen:
                    continue
                seen.add((host, port))
                default = {"https": 443, "ajp": 8009}.get(target.group(1).split(":")[0].lower(), 80)
                refs.append({"type": m.group(1), "host": host, "port": port or default, "raw": m.group(0).strip()[:200]})
        if files:
            self.method(item, "config")
        item["config_summary"] = {"Listen": sorted(set(listen))[:20], "ServerName": sorted(set(names))[:20],
                                  "config_files": len(files)}
        item["references"] = refs[:50]


class NginxDetector(Detector):
    name = "nginx"

    def detect(self, ctx: Context) -> list[dict]:
        out, seen = [], set()
        for p in ctx.roots(ctx.find(names=("nginx",))):
            exe = p.get("exe") or which("nginx")
            if not exe or exe in seen:
                continue
            seen.add(exe)
            banner = ctx.run([exe, "-v"], timeout=10) or ""
            item = self.base("nginx", "Nginx", "F5 / Nginx", p, exe_path=exe)
            item["version"] = find_version(banner, r"nginx/(\d+\.\d+\.\d+)")
            item["version_source"] = "nginx -v"
            if item["version"]:
                self.method(item, "binary_version")
            joined = " ".join(p.get("argv") or [])
            m = re.search(r"-c\s+(\S+)", joined)
            conf = m.group(1) if m else None
            if not conf:
                build = ctx.run([exe, "-V"], timeout=10) or ""
                m = re.search(r"--conf-path=(\S+)", build)
                conf = m.group(1) if m else None
            if not conf or not os.path.isfile(conf):
                conf = next((c for c in ("/etc/nginx/nginx.conf", os.path.join(os.path.dirname(exe), "conf", "nginx.conf"),
                                         "/usr/local/nginx/conf/nginx.conf") if os.path.isfile(c)), conf)
            root = os.path.dirname(conf) if conf else os.path.dirname(exe)
            item.update(install_path=root, config_path=conf, ports=ctx.ports_of(p["pid"]),
                        install_source=ctx.install_source(exe, "nginx", "nginx-core"), install_date=file_mtime_date(root))
            svc = ctx.service("nginx")
            if svc:
                item["service_name"] = svc["name"]
                self.method(item, "service")
            self._config(item, conf)
            out.append(item)
        if not out:
            pkg = ctx.package("nginx", "nginx-core")
            if pkg:
                item = self.base("nginx", "Nginx", "F5 / Nginx", version=pkg.get("version"), version_source="package",
                                 install_source="os_package", status="stopped", config_path="/etc/nginx/nginx.conf")
                self.method(item, "package")
                out.append(item)
        return out

    def _config(self, item: dict, conf: str | None) -> None:
        if not conf:
            return
        base = os.path.dirname(conf)
        files = _conf_files(conf, [os.path.join(base, "conf.d", "*.conf"), os.path.join(base, "sites-enabled", "*"),
                                   os.path.join(base, "default.d", "*.conf")])
        listen, names, refs, seen, upstreams = [], [], [], set(), set()
        texts = [_strip_comments(read_text(f, 512 * 1024) or "") for f in files]
        for text in texts:
            upstreams |= set(re.findall(r"^\s*upstream\s+(\S+)\s*\{", text, re.M))
        for text in texts:
            listen += re.findall(r"^\s*listen\s+([^;]+);", text, re.M)
            names += [n for line in re.findall(r"^\s*server_name\s+([^;]+);", text, re.M) for n in line.split()]
            for block in re.finditer(r"upstream\s+\S+\s*\{([^}]*)\}", text, re.S):
                for m in re.finditer(r"^\s*server\s+([^;\s]+)([^;]*);", block.group(1), re.M):
                    host, port = parse_host_port(m.group(1)) if ":" in m.group(1) else (m.group(1), 80)
                    if host and not host.startswith("unix") and (host, port) not in seen:
                        seen.add((host, port))
                        refs.append({"type": "upstream", "host": host, "port": port or 80, "raw": m.group(0).strip()[:200]})
            for m in re.finditer(r"^\s*(proxy_pass|fastcgi_pass|uwsgi_pass|grpc_pass)\s+([^;]+);", text, re.M):
                target = m.group(2).strip()
                if "unix:" in target or "$" in target:
                    continue
                host, port = parse_host_port(target if "//" in target else f"//{target}")
                if not host or host in upstreams or (host, port) in seen:
                    continue
                seen.add((host, port))
                default = 443 if target.startswith(("https", "grpcs")) else 80
                refs.append({"type": m.group(1), "host": host, "port": port or default, "raw": m.group(0).strip()[:200]})
        if files:
            self.method(item, "config")
        item["config_summary"] = {"listen": sorted({l.strip() for l in listen})[:20],
                                  "server_name": sorted(set(names) - {"_"})[:20], "config_files": len(files)}
        item["references"] = refs[:50]


class IisDetector(Detector):
    name = "iis"

    def detect(self, ctx: Context) -> list[dict]:
        if not ctx.is_windows:
            return []
        reg = reg_values(r"SOFTWARE\Microsoft\InetStp")
        if not reg:
            return []
        major, minor = reg.get("MajorVersion"), reg.get("MinorVersion")
        version = f"{major}.{minor}" if major is not None else find_version(str(reg.get("VersionString") or ""), r"(\d+\.\d+)")
        workers = ctx.find(names=("w3wp",))
        svc = ctx.service("W3SVC")
        root = reg.get("InstallPath") or os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "inetsrv")
        conf = os.path.join(root, "config", "applicationHost.config")
        item = self.base("iis", "Microsoft IIS", "Microsoft", workers[0] if workers else None,
                         version=version, version_source="registry", install_path=root, config_path=conf,
                         install_source="os_feature", service_name="W3SVC" if svc else None)
        item["status"] = (svc or {}).get("status") or ("running" if workers else "installed")
        item["detection_methods"] = ["registry"] + (["service"] if svc else []) + (["process"] if workers else [])
        text = read_text(conf, 2 * 1024 * 1024)  # readable by administrators only
        ports, sites = set(), []
        if text:
            self.method(item, "config")
            sites = re.findall(r'<site\s+name="([^"]+)"', text)
            for proto, info in re.findall(r'<binding\s+protocol="(https?)"\s+bindingInformation="([^"]*)"', text):
                parts = info.split(":")
                if len(parts) >= 2 and parts[1].isdigit():
                    ports.add(int(parts[1]))
            item["references"] = []
        item["ports"] = sorted(ports)
        item["config_summary"] = {"sites": sites[:30], "worker_processes": len(workers),
                                  "config_readable": text is not None}
        return [item]


class WebtoBDetector(Detector):
    """TmaxSoft WebtoB. Version is read with the product's own version command (best effort)."""

    name = "webtob"

    def detect(self, ctx: Context) -> list[dict]:
        procs = ctx.find(names=("wsm",)) or ctx.roots(ctx.find(names=("htl", "hth")))
        out, seen = [], set()
        for p in procs:
            env = ctx.env_of(p["pid"], "WEBTOBDIR")
            exe = p.get("exe")
            home = env.get("WEBTOBDIR") or (os.path.dirname(os.path.dirname(exe)) if exe else None)
            if not home or home in seen:
                continue
            seen.add(home)
            item = self.base("webtob", "TmaxSoft WebtoB", "TmaxSoft", p, install_path=home, install_source="binary")
            for tool, args in (("wscfl", ["-version"]), ("wsadmin", ["-v"])):
                path = os.path.join(home, "bin", tool + (".exe" if ctx.is_windows else ""))
                if os.path.isfile(path):
                    banner = ctx.run([path, *args], timeout=10) or ""
                    if "webtob" in banner.lower():
                        item["version"] = find_version(banner)
                        item["version_source"] = f"{tool} {' '.join(args)}"
                        item["edition"] = banner.strip().splitlines()[0][:120] if banner.strip() else None
                        self.method(item, "binary_version")
                        break
            conf = next((c for c in glob.glob(os.path.join(home, "config", "*.m"))), None)
            item["config_path"] = conf
            item["ports"] = sorted({port for q in ctx.find(names=("wsm", "htl", "hth")) for port in ctx.ports_of(q["pid"], False)})
            text = read_text(conf, 512 * 1024)
            if text:
                self.method(item, "config")
                item["config_summary"] = {"PORT": re.findall(r'\bPORT\s*=\s*"?([\d,\s]+)"?', text)[:10],
                                          "JSVPORT": re.findall(r"\bJSVPORT\s*=\s*(\d+)", text)[:5]}
            item["install_date"] = file_mtime_date(home)
            out.append(item)
        return out
