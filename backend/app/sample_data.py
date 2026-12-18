"""Test fixtures: a small hybrid estate (On-Prem + VPC1~4) for demos and UI checks.

IMPORTANT: this is NOT collected data. Every row created here is tagged
``data_source='sample'`` and is shown with a SAMPLE badge in the UI, in exports
and in reports. Payloads go through the same ingestion pipeline as real agent
data, so the fixtures also exercise normalisation, change detection, topology
and vulnerability matching.

    python -m app.sample_data load     # create / refresh sample data
    python -m app.sample_data clear    # remove every sample row
"""
from __future__ import annotations

import copy
import sys
import uuid
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .models import Agent, DiscoveredHost, Environment, Server, Subnet, TopologyLink, utcnow
from .security import encrypt, new_agent_secret
from .services.ingest import ingest_inventory

LINUX_OS = {
    "rocky8": ("Rocky Linux 8.9 (Green Obsidian)", "rocky", "8.9", "4.18.0-513.5.1.el8_9.x86_64", "rpm"),
    "rocky9": ("Rocky Linux 9.3 (Blue Onyx)", "rocky", "9.3", "5.14.0-362.8.1.el9_3.x86_64", "rpm"),
    "rhel7": ("Red Hat Enterprise Linux Server 7.9 (Maipo)", "rhel", "7.9", "3.10.0-1160.el7.x86_64", "rpm"),
    "rhel8": ("Red Hat Enterprise Linux 8.8 (Ootpa)", "rhel", "8.8", "4.18.0-477.10.1.el8_8.x86_64", "rpm"),
    "ol8": ("Oracle Linux Server 8.8", "ol", "8.8", "5.15.0-101.103.2.1.el8uek.x86_64", "rpm"),
    "centos7": ("CentOS Linux 7 (Core)", "centos", "7.9", "3.10.0-1160.el7.x86_64", "rpm"),
    "alma9": ("AlmaLinux 9.2 (Turquoise Kodkod)", "almalinux", "9.2", "5.14.0-284.11.1.el9_2.x86_64", "rpm"),
    "ubuntu20": ("Ubuntu 20.04.6 LTS", "ubuntu", "20.04", "5.4.0-169-generic", "dpkg"),
    "ubuntu22": ("Ubuntu 22.04.3 LTS", "ubuntu", "22.04", "5.15.0-91-generic", "dpkg"),
    "debian11": ("Debian GNU/Linux 11 (bullseye)", "debian", "11", "5.10.0-26-amd64", "dpkg"),
    "debian12": ("Debian GNU/Linux 12 (bookworm)", "debian", "12", "6.1.0-17-amd64", "dpkg"),
    "sles15": ("SUSE Linux Enterprise Server 15 SP4", "sles", "15.4", "5.14.21-150400.24.100-default", "rpm"),
}
WINDOWS_OS = {
    "win2012r2": ("Microsoft Windows Server 2012 R2 Standard", "6.3.9600", "6.3.9600.21620"),
    "win2016": ("Microsoft Windows Server 2016 Standard", "10.0.14393", "10.0.14393.6614"),
    "win2019": ("Microsoft Windows Server 2019 Datacenter", "10.0.17763", "10.0.17763.5206"),
    "win2022": ("Microsoft Windows Server 2022 Standard", "10.0.20348", "10.0.20348.2159"),
}


def mw(product, name, version, path, port, proc, user, *, src="binary", conf=None, refs=None, edition=None, summary=None):
    return {"product": product, "display_name": name, "version": version, "install_path": path, "port": port,
            "proc": proc, "user": user, "install_source": src, "config_path": conf, "references": refs or [],
            "edition": edition, "config_summary": summary}


def dbi(product, name, version, path, port, proc, user, *, sid=None, instance=None, edition=None, src="binary",
        conf=None, patch=None, listener=None):
    return {"product": product, "display_name": name, "version": version, "install_path": path, "port": port,
            "proc": proc, "user": user, "sid": sid, "instance_name": instance, "edition": edition,
            "install_source": src, "config_path": conf, "patch_info": patch, "listener": listener}


def ref(kind, host, port, raw):
    return {"type": kind, "host": host, "port": port, "raw": raw}


# host, env, ip, os, cpu, mem_gb, disk_gb, middleware, databases, outbound [(ip, port, process)], agent health
SPECS: list[dict] = [
    # ---------------- On-Premises ----------------
    dict(host="op-web01", env="onprem", ip="10.10.1.11", os="rocky8", cpu=8, mem=16, disk=200,
         mw=[mw("apache_httpd", "Apache HTTP Server", "2.4.37", "/etc/httpd", 80, "httpd", "apache", src="os_package",
                conf="/etc/httpd/conf/httpd.conf",
                refs=[ref("ProxyPass", "10.10.2.21", 8080, "ProxyPass /app http://10.10.2.21:8080/app"),
                      ref("ProxyPass", "10.10.2.22", 8088, "ProxyPass /biz http://10.10.2.22:8088/biz")],
                summary={"ServerName": "www.corp.example", "Listen": "80, 443", "SSLProtocol": "TLSv1.2"})],
         out=[("10.10.2.21", 8080, "httpd"), ("10.10.2.22", 8088, "httpd")]),
    dict(host="op-was01", env="onprem", ip="10.10.2.21", os="rhel8", cpu=16, mem=64, disk=300,
         mw=[mw("tomcat", "Apache Tomcat", "9.0.65", "/opt/tomcat9", 8080, "java", "tomcat",
                conf="/opt/tomcat9/conf/server.xml",
                refs=[ref("jdbc", "10.10.3.31", 1521, "jdbc:oracle:thin:@10.10.3.31:1521/ORCL")],
                summary={"connector_ports": [8080, 8009], "java_version": "1.8.0_372", "jvm_xmx": "4g"})],
         out=[("10.10.3.31", 1521, "java")]),
    dict(host="op-was02", env="onprem", ip="10.10.2.22", os="rhel7", cpu=16, mem=64, disk=300,
         mw=[mw("jeus", "TmaxSoft JEUS", "8.5", "/app/jeus8", 8088, "java", "jeus", conf="/app/jeus8/domains/jeus_domain/config/domain.xml",
                refs=[ref("jdbc", "10.10.3.32", 8629, "jdbc:tibero:thin:@10.10.3.32:8629:tibero")],
                summary={"domain": "jeus_domain", "servers": ["adminServer", "server1"]}),
             mw("webtob", "TmaxSoft WebtoB", "5.0", "/app/webtob", 8081, "htl", "jeus", conf="/app/webtob/config/http.m")],
         out=[("10.10.3.32", 8629, "java")], health="offline"),
    dict(host="op-db01", env="onprem", ip="10.10.3.31", os="ol8", cpu=32, mem=256, disk=2000,
         db=[dbi("oracle_database", "Oracle Database", "19.3.0.0.0", "/u01/app/oracle/product/19.0.0/dbhome_1", 1521,
                 "ora_pmon_ORCL", "oracle", sid="ORCL", edition="Enterprise Edition", conf="/u01/app/oracle/product/19.0.0/dbhome_1/dbs/spfileORCL.ora",
                 patch="Database Release Update 19.3.0.0.190416", listener={"name": "LISTENER", "port": 1521, "status": "running"})]),
    dict(host="op-db02", env="onprem", ip="10.10.3.32", os="rhel8", cpu=16, mem=128, disk=1000,
         db=[dbi("tibero", "Tibero", "6.0", "/app/tibero6", 8629, "tbsvr", "tibero", sid="tibero",
                 conf="/app/tibero6/config/tibero.tip", patch="FS07")]),
    dict(host="op-db03", env="onprem", ip="10.10.3.33", os="centos7", cpu=8, mem=64, disk=500,
         db=[dbi("altibase", "Altibase", "7.1.0.9.2", "/home/altibase/altibase_home", 20300, "altibase", "altibase",
                 instance="mydb", conf="/home/altibase/altibase_home/conf/altibase.properties")], health="none"),
    dict(host="op-leg01", env="onprem", ip="10.10.2.31", os="rhel7", cpu=8, mem=32, disk=300,
         mw=[mw("websphere", "IBM WebSphere Application Server", "9.0.5.10", "/opt/IBM/WebSphere/AppServer", 9080, "java", "wasadm",
                edition="ND", conf="/opt/IBM/WebSphere/AppServer/profiles/AppSrv01/config",
                refs=[ref("jdbc", "localhost", 50000, "jdbc:db2://localhost:50000/SAMPLE")])],
         db=[dbi("db2", "IBM Db2", "11.5.8.0", "/opt/ibm/db2/V11.5", 50000, "db2sysc", "db2inst1", instance="db2inst1",
                 edition="Standard")]),
    dict(host="OP-WIN01", env="onprem", ip="10.10.4.41", os="win2016", cpu=8, mem=32, disk=500,
         mw=[mw("iis", "Microsoft IIS", "10.0", r"C:\Windows\System32\inetsrv", 80, "w3wp.exe", "IIS APPPOOL\\DefaultAppPool",
                src="os_feature", conf=r"C:\Windows\System32\inetsrv\config\applicationHost.config",
                summary={"sites": ["Default Web Site", "intranet"], "bindings": ["http/*:80:", "https/*:443:"]})],
         db=[dbi("mssql", "Microsoft SQL Server", "13.0.5026.0", r"C:\Program Files\Microsoft SQL Server\MSSQL13.MSSQLSERVER\MSSQL",
                 1433, "sqlservr.exe", "NT Service\\MSSQLSERVER", instance="MSSQLSERVER", edition="Standard Edition (64-bit)",
                 patch="SP2")]),
    dict(host="OP-WIN02", env="onprem", ip="10.10.4.42", os="win2012r2", cpu=4, mem=16, disk=300,
         mw=[mw("iis", "Microsoft IIS", "8.5", r"C:\Windows\System32\inetsrv", 80, "w3wp.exe", "IIS APPPOOL\\DefaultAppPool",
                src="os_feature", conf=r"C:\Windows\System32\inetsrv\config\applicationHost.config")],
         out=[("10.10.4.41", 1433, "w3wp.exe")], health="offline"),
    # ---------------- VPC 1 : 3-tier web service ----------------
    dict(host="v1-web01", env="vpc1", ip="10.21.1.11", os="ubuntu22", cpu=4, mem=8, disk=100,
         mw=[mw("nginx", "Nginx", "1.18.0", "/etc/nginx", 80, "nginx", "www-data", src="os_package", conf="/etc/nginx/nginx.conf",
                refs=[ref("proxy_pass", "10.21.2.21", 8080, "proxy_pass http://10.21.2.21:8080"),
                      ref("upstream", "10.21.2.22", 8080, "server 10.21.2.22:8080 backup")],
                summary={"worker_processes": "auto", "server_names": ["shop.example.com"], "listen": [80, 443]})],
         out=[("10.21.2.21", 8080, "nginx")]),
    dict(host="v1-was01", env="vpc1", ip="10.21.2.21", os="ubuntu22", cpu=8, mem=32, disk=200,
         mw=[mw("tomcat", "Apache Tomcat", "10.1.16", "/opt/tomcat10", 8080, "java", "tomcat", conf="/opt/tomcat10/conf/server.xml",
                refs=[ref("jdbc", "10.21.3.31", 3306, "jdbc:mysql://10.21.3.31:3306/shop"),
                      ref("redis", "10.21.3.41", 6379, "spring.redis.host=10.21.3.41")],
                summary={"connector_ports": [8080], "java_version": "17.0.9"})],
         out=[("10.21.3.31", 3306, "java"), ("10.21.3.41", 6379, "java"), ("10.21.9.99", 9200, "java")]),
    dict(host="v1-db01", env="vpc1", ip="10.21.3.31", os="ubuntu20", cpu=8, mem=64, disk=500,
         db=[dbi("mysql", "MySQL", "8.0.33", "/usr/sbin", 3306, "mysqld", "mysql", edition="Community",
                 conf="/etc/mysql/mysql.conf.d/mysqld.cnf")]),
    dict(host="v1-cache01", env="vpc1", ip="10.21.3.41", os="debian11", cpu=4, mem=16, disk=100,
         mw=[mw("redis", "Redis", "6.2.6", "/opt/redis", 6379, "redis-server", "redis", conf="/opt/redis/redis.conf",
                summary={"bind": "0.0.0.0", "protected-mode": "no", "requirepass": "****", "maxmemory": "8gb"})]),
    # ---------------- VPC 2 : messaging / API ----------------
    dict(host="v2-was01", env="vpc2", ip="10.22.1.21", os="rocky9", cpu=8, mem=32, disk=200,
         mw=[mw("wildfly", "WildFly", "26.1.3", "/opt/wildfly", 8080, "java", "wildfly", conf="/opt/wildfly/standalone/configuration/standalone.xml",
                refs=[ref("jdbc", "10.22.2.31", 5432, "jdbc:postgresql://10.22.2.31:5432/api"),
                      ref("kafka", "10.22.3.41", 9092, "bootstrap.servers=10.22.3.41:9092")])],
         out=[("10.22.2.31", 5432, "java"), ("10.22.3.41", 9092, "java")]),
    dict(host="v2-db01", env="vpc2", ip="10.22.2.31", os="rocky9", cpu=8, mem=64, disk=500,
         db=[dbi("postgresql", "PostgreSQL", "14.9", "/usr/pgsql-14", 5432, "postgres", "postgres",
                 conf="/var/lib/pgsql/14/data/postgresql.conf")]),
    dict(host="v2-mq01", env="vpc2", ip="10.22.3.41", os="alma9", cpu=8, mem=32, disk=500,
         mw=[mw("kafka", "Apache Kafka", "3.5.1", "/opt/kafka", 9092, "java", "kafka", conf="/opt/kafka/config/server.properties",
                summary={"broker.id": "1", "listeners": "PLAINTEXT://:9092"}),
             mw("rabbitmq", "RabbitMQ", "3.11.10", "/usr/lib/rabbitmq", 5672, "beam.smp", "rabbitmq",
                conf="/etc/rabbitmq/rabbitmq.conf")]),
    # ---------------- VPC 3 : Windows workloads + hybrid link to On-Prem ----------------
    dict(host="V3-WIN01", env="vpc3", ip="10.23.1.11", os="win2022", cpu=8, mem=32, disk=300,
         mw=[mw("iis", "Microsoft IIS", "10.0", r"C:\Windows\System32\inetsrv", 443, "w3wp.exe", "IIS APPPOOL\\portal",
                src="os_feature", conf=r"C:\Windows\System32\inetsrv\config\applicationHost.config",
                refs=[ref("connectionString", "10.23.2.31", 1433, "Server=10.23.2.31,1433;Database=portal")])],
         out=[("10.23.2.31", 1433, "w3wp.exe")]),
    dict(host="V3-DB01", env="vpc3", ip="10.23.2.31", os="win2019", cpu=16, mem=128, disk=1000,
         db=[dbi("mssql", "Microsoft SQL Server", "15.0.4153.1", r"C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL",
                 1433, "sqlservr.exe", "NT Service\\MSSQLSERVER", instance="MSSQLSERVER", edition="Enterprise Edition (64-bit)",
                 patch="CU12")]),
    dict(host="v3-app01", env="vpc3", ip="10.23.1.21", os="sles15", cpu=8, mem=32, disk=200,
         mw=[mw("weblogic", "Oracle WebLogic Server", "12.2.1.4.0", "/u01/oracle/middleware/wlserver", 7001, "java", "oracle",
                conf="/u01/oracle/user_projects/domains/base_domain/config/config.xml",
                refs=[ref("jdbc", "10.10.3.31", 1521, "jdbc:oracle:thin:@10.10.3.31:1521/ORCL")])],
         out=[("10.10.3.31", 1521, "java")]),
    # ---------------- VPC 4 : legacy lift-and-shift ----------------
    dict(host="v4-web01", env="vpc4", ip="10.24.1.11", os="debian12", cpu=4, mem=8, disk=100,
         mw=[mw("nginx", "Nginx", "1.22.1", "/etc/nginx", 80, "nginx", "www-data", src="os_package", conf="/etc/nginx/nginx.conf",
                refs=[ref("proxy_pass", "10.24.2.21", 8080, "proxy_pass http://10.24.2.21:8080")])],
         out=[("10.24.2.21", 8080, "nginx")]),
    dict(host="v4-app01", env="vpc4", ip="10.24.2.21", os="centos7", cpu=8, mem=32, disk=200,
         mw=[mw("jboss_eap", "JBoss EAP", "7.4.0", "/opt/jboss-eap-7.4", 8080, "java", "jboss", edition="GA",
                conf="/opt/jboss-eap-7.4/standalone/configuration/standalone.xml",
                refs=[ref("jdbc", "10.24.3.31", 3306, "jdbc:mariadb://10.24.3.31:3306/legacy"),
                      ref("mongodb", "10.24.3.32", 27017, "mongodb://10.24.3.32:27017/logs")])],
         out=[("10.24.3.31", 3306, "java")]),
    dict(host="v4-db01", env="vpc4", ip="10.24.3.31", os="centos7", cpu=8, mem=64, disk=500,
         db=[dbi("mariadb", "MariaDB", "10.5.22", "/usr/sbin", 3306, "mariadbd", "mysql", conf="/etc/my.cnf.d/server.cnf")]),
    dict(host="v4-db02", env="vpc4", ip="10.24.3.32", os="ubuntu22", cpu=8, mem=64, disk=500,
         db=[dbi("mongodb", "MongoDB", "6.0.8", "/usr/bin", 27017, "mongod", "mongodb", edition="Community",
                 conf="/etc/mongod.conf")]),
]

_PORT_PROC = {22: "sshd", 3389: "TermService", 135: "RpcSs", 445: "System"}


def build_payload(spec: dict) -> dict:
    """Builds an agent-format inventory payload for one sample host."""
    is_win = spec["os"].startswith("win")
    host, ip = spec["host"], spec["ip"]
    octets = ip.split(".")
    gateway = ".".join(octets[:3] + ["1"])
    pid = 1000 + int(octets[3]) * 10
    middleware, databases, ports, processes, services = [], [], [], [], []

    base_ports = [3389, 135, 445] if is_win else [22]
    for p in base_ports:
        ports.append({"protocol": "tcp", "address": "0.0.0.0", "port": p, "pid": 400 + p % 97, "process": _PORT_PROC[p]})
    if not is_win:
        processes += [
            {"pid": 1, "ppid": 0, "name": "systemd", "username": "root", "exe": "/usr/lib/systemd/systemd", "cmdline": "/usr/lib/systemd/systemd --system", "memory_mb": 12.0},
            {"pid": 950, "ppid": 1, "name": "sshd", "username": "root", "exe": "/usr/sbin/sshd", "cmdline": "/usr/sbin/sshd -D", "memory_mb": 6.5},
        ]
        services += [{"name": "sshd.service", "display_name": "OpenSSH server daemon", "status": "running", "start_type": "enabled"},
                     {"name": "chronyd.service", "display_name": "NTP client/server", "status": "running", "start_type": "enabled"}]
    else:
        processes += [{"pid": 4, "ppid": 0, "name": "System", "username": "NT AUTHORITY\\SYSTEM", "exe": None, "cmdline": None, "memory_mb": 0.2},
                      {"pid": 720, "ppid": 600, "name": "svchost.exe", "username": "NT AUTHORITY\\NETWORK SERVICE", "exe": r"C:\Windows\System32\svchost.exe", "cmdline": r"C:\Windows\System32\svchost.exe -k termsvcs", "memory_mb": 48.0}]
        services += [{"name": "TermService", "display_name": "Remote Desktop Services", "status": "running", "start_type": "manual", "run_as": "NT Authority\\NetworkService"},
                     {"name": "W32Time", "display_name": "Windows Time", "status": "running", "start_type": "auto", "run_as": "NT AUTHORITY\\LocalService"}]

    for m in spec.get("mw", []):
        pid += 7
        exe = m["proc"] if is_win else {"java": "/usr/lib/jvm/java/bin/java"}.get(m["proc"], f"/usr/sbin/{m['proc']}")
        middleware.append({
            "product": m["product"], "display_name": m["display_name"], "version": m["version"],
            "version_source": "sample", "edition": m["edition"], "install_path": m["install_path"], "exe_path": exe,
            "install_source": m["install_source"], "status": "running", "pid": pid, "run_user": m["user"],
            "service_name": ("W3SVC" if m["product"] == "iis" else f"{m['product']}.service"), "ports": [m["port"]],
            "config_path": m["config_path"], "config_summary": m["config_summary"], "references": m["references"],
            "detection_methods": ["process", "config"],
        })
        ports.append({"protocol": "tcp", "address": "0.0.0.0", "port": m["port"], "pid": pid, "process": m["proc"]})
        processes.append({"pid": pid, "ppid": 1, "name": m["proc"], "username": m["user"], "exe": exe,
                          "cmdline": f"{exe} -Dproduct={m['product']} -Dhome={m['install_path']}", "memory_mb": 512.0})
        services.append({"name": "W3SVC" if m["product"] == "iis" else f"{m['product']}.service",
                         "display_name": m["display_name"], "status": "running", "start_type": "auto" if is_win else "enabled",
                         "run_as": m["user"]})
    for d in spec.get("db", []):
        pid += 11
        databases.append({
            "product": d["product"], "display_name": d["display_name"], "version": d["version"], "version_source": "sample",
            "edition": d["edition"], "instance_name": d["instance_name"], "sid": d["sid"], "port": d["port"],
            "status": "running", "pid": pid, "run_user": d["user"], "install_path": d["install_path"],
            "install_source": d["install_source"], "config_path": d["config_path"], "patch_info": d["patch_info"],
            "listener": d["listener"], "service_name": d["instance_name"] if is_win else f"{d['product']}.service",
            "detection_methods": ["process", "config"],
        })
        ports.append({"protocol": "tcp", "address": "0.0.0.0", "port": d["port"], "pid": pid, "process": d["proc"]})
        processes.append({"pid": pid, "ppid": 1, "name": d["proc"], "username": d["user"],
                          "exe": f"{d['install_path']}/{d['proc']}", "cmdline": d["proc"], "memory_mb": 4096.0})
        services.append({"name": d["instance_name"] if is_win and d["instance_name"] else f"{d['product']}.service",
                         "display_name": d["display_name"], "status": "running",
                         "start_type": "auto" if is_win else "enabled", "run_as": d["user"]})

    connections = [
        {"protocol": "tcp", "local_address": ip, "local_port": 40000 + n * 13, "remote_address": rip,
         "remote_port": rport, "state": "ESTABLISHED", "process": proc}
        for n, (rip, rport, proc) in enumerate(spec.get("out", []), start=1)
    ]

    if is_win:
        name, version, build = WINDOWS_OS[spec["os"]]
        system = {"hostname": host, "fqdn": f"{host.lower()}.corp.example", "os_family": "windows", "os_name": name,
                  "os_distribution": "windows", "os_version": version, "os_build": build, "kernel_version": build,
                  "architecture": "AMD64", "virtualization": "VMware", "manufacturer": "VMware, Inc.",
                  "model": "VMware Virtual Platform", "timezone": "Korea Standard Time"}
        packages = [{"name": "KB5034119", "version": None, "source": "hotfix", "install_date": "2026-01-15", "vendor": "Microsoft"}]
        software = [{"name": "Microsoft Visual C++ 2015-2022 Redistributable (x64)", "version": "14.36.32532.0",
                     "vendor": "Microsoft Corporation", "source": "registry"}]
        software += [{"name": d["display_name"], "version": d["version"], "vendor": "Microsoft Corporation", "source": "registry"}
                     for d in spec.get("db", [])]
        accounts = {"users": [{"name": "Administrator", "sid": "S-1-5-21-1000-500", "is_admin": True, "disabled": False},
                              {"name": "Guest", "sid": "S-1-5-21-1000-501", "is_admin": False, "disabled": True},
                              {"name": "svc_deploy", "sid": "S-1-5-21-1000-1105", "is_admin": True, "disabled": False}],
                    "groups": [{"name": "Administrators", "sid": "S-1-5-32-544", "members": ["Administrator", "svc_deploy"], "is_admin": True}]}
        security = {"firewall": {"status": "enabled", "engine": "Windows Defender Firewall",
                                 "profiles": {"Domain": True, "Private": True, "Public": True}},
                    "settings": {"uac_enabled": True, "rdp_enabled": True, "rdp_nla_required": spec["os"] != "win2012r2",
                                 "smb1_enabled": spec["os"] == "win2012r2"}}
        fs = [{"device": "C:", "mountpoint": "C:\\", "fstype": "NTFS", "total_gb": 100, "used_gb": 61.2, "use_pct": 61.2},
              {"device": "D:", "mountpoint": "D:\\", "fstype": "NTFS", "total_gb": spec["disk"] - 100, "used_gb": round((spec["disk"] - 100) * 0.4, 1), "use_pct": 40.0}]
        disks = [{"device": r"\\.\PHYSICALDRIVE0", "model": "VMware Virtual disk", "media_type": "SSD", "size_gb": spec["disk"]}]
        iface = "Ethernet0"
    else:
        name, distro, version, kernel, pkg = LINUX_OS[spec["os"]]
        system = {"hostname": host, "fqdn": f"{host}.corp.example", "os_family": "linux", "os_name": name,
                  "os_distribution": distro, "os_version": version, "kernel_version": kernel, "architecture": "x86_64",
                  "virtualization": "kvm" if spec["env"] != "onprem" else "vmware",
                  "manufacturer": "Amazon EC2" if spec["env"] != "onprem" else "VMware, Inc.",
                  "model": "m5.xlarge" if spec["env"] != "onprem" else "VMware Virtual Platform", "timezone": "Asia/Seoul"}
        arch = "amd64" if pkg == "dpkg" else "x86_64"
        ssl_ver = {"rpm": "1.1.1k-12.el8_9" if "8" in version[:1] else ("1.0.2k-26.el7_9" if version.startswith("7") else "3.0.7-25.el9_3"),
                   "dpkg": "3.0.2-0ubuntu1.12" if distro == "ubuntu" else "3.0.11-1~deb12u2"}[pkg]
        packages = [
            {"name": "openssl", "version": ssl_ver, "arch": arch, "source": pkg},
            {"name": "openssh-server", "version": "8.0p1-19.el8_9" if pkg == "rpm" else "1:8.9p1-3ubuntu0.6", "arch": arch, "source": pkg},
            {"name": "bash", "version": "4.4.20-4.el8_6" if pkg == "rpm" else "5.1-6ubuntu1", "arch": arch, "source": pkg},
            {"name": "sudo", "version": "1.9.5p2-1.el8_9" if pkg == "rpm" else "1.9.9-1ubuntu2.4", "arch": arch, "source": pkg},
            {"name": "curl", "version": "7.61.1-33.el8_9.5" if pkg == "rpm" else "7.81.0-1ubuntu1.15", "arch": arch, "source": pkg},
        ]
        packages += [{"name": {"apache_httpd": "httpd"}.get(m["product"], m["product"]), "version": f"{m['version']}-1", "arch": arch, "source": pkg}
                     for m in spec.get("mw", []) if m["install_source"] == "os_package"]
        software = []
        accounts = {"users": [{"name": "root", "uid": 0, "gid": 0, "home": "/root", "shell": "/bin/bash", "is_admin": True},
                              {"name": "ops", "uid": 1000, "gid": 1000, "home": "/home/ops", "shell": "/bin/bash", "is_admin": True},
                              {"name": "tmpadmin", "uid": 1010, "gid": 1010, "home": "/home/tmpadmin", "shell": "/bin/bash", "is_admin": True}]
                    + [{"name": x["user"], "uid": 990, "gid": 990, "shell": "/sbin/nologin", "is_admin": False}
                       for x in (spec.get("mw", []) + spec.get("db", []))[:1]],
                    "groups": [{"name": "wheel" if pkg == "rpm" else "sudo", "gid": 10, "members": ["ops", "tmpadmin"], "is_admin": True}]}
        fw_on = spec["host"] not in ("v1-cache01", "v4-app01")
        security = {"firewall": {"status": "enabled" if fw_on else "disabled", "engine": "firewalld" if pkg == "rpm" else "ufw"},
                    "settings": {"selinux": "enforcing" if pkg == "rpm" and fw_on else ("permissive" if pkg == "rpm" else "n/a"),
                                 "ssh_permit_root_login": "no" if fw_on else "yes", "ssh_password_authentication": "no" if fw_on else "yes"}}
        fs = [{"device": "/dev/mapper/vg-root", "mountpoint": "/", "fstype": "xfs" if pkg == "rpm" else "ext4", "total_gb": 50, "used_gb": 21.4, "use_pct": 42.8},
              {"device": "/dev/mapper/vg-data", "mountpoint": "/data", "fstype": "xfs" if pkg == "rpm" else "ext4",
               "total_gb": spec["disk"] - 50, "used_gb": round((spec["disk"] - 50) * 0.55, 1), "use_pct": 55.0}]
        disks = [{"device": "/dev/sda", "model": "Virtual disk", "media_type": "SSD", "size_gb": spec["disk"]}]
        iface = "eth0" if spec["env"] != "onprem" else "ens192"

    system.update({"boot_time": (utcnow() - timedelta(days=37, hours=int(octets[3]))).isoformat() + "Z",
                   "uptime_seconds": 37 * 86400 + int(octets[3]) * 3600, "serial_number": f"SAMPLE-{host.upper()}"})
    mac = "02:00:%02X:%02X:%02X:%02X" % tuple(int(o) for o in octets)
    return {
        "schema_version": 1, "agent_version": "sample", "collected_at": utcnow().isoformat() + "Z", "duration_ms": 0,
        "asset_key": f"sample:{host}", "errors": [], "system": system,
        "hardware": {"cpu_model": "Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz", "cpu_sockets": 1 if spec["cpu"] <= 8 else 2,
                     "cpu_physical_cores": spec["cpu"] // 2, "cpu_logical_cores": spec["cpu"],
                     "memory_total_mb": spec["mem"] * 1024, "swap_total_mb": 4096, "disks": disks, "filesystems": fs},
        "network": {
            "primary_ip": ip,
            "interfaces": [{"name": iface, "mac": mac, "is_up": True, "mtu": 1500, "speed_mbps": 10000,
                            "addresses": [{"address": ip, "prefix": 24}]}],
            "default_gateway": gateway, "dns_servers": [".".join(octets[:2] + ["0", "2"])],
            "routes": [{"destination": "0.0.0.0/0", "gateway": gateway, "interface": iface, "metric": 100},
                       {"destination": ".".join(octets[:3] + ["0"]) + "/24", "gateway": None, "interface": iface, "metric": 0}],
            "listening_ports": ports, "connections": connections,
        },
        "processes": processes, "services": services, "packages": packages, "software": software,
        "accounts": accounts, "security": security, "middleware": middleware, "databases": databases,
    }


def _previous_state(payload: dict) -> dict:
    """An earlier state of the same host, so the second ingest produces realistic change history."""
    prev = copy.deepcopy(payload)
    if prev["packages"] and prev["packages"][0].get("version"):
        prev["packages"][0]["version"] = prev["packages"][0]["version"] + ".old"
    users = prev["accounts"]["users"]
    prev["accounts"]["users"] = [u for u in users if u["name"] not in ("tmpadmin", "svc_deploy")]
    for g in prev["accounts"]["groups"]:
        g["members"] = [m for m in g["members"] if m not in ("tmpadmin", "svc_deploy")]
    if prev["middleware"]:
        parts = prev["middleware"][0]["version"].split(".")
        if parts[-1].isdigit() and int(parts[-1]) > 0:
            parts[-1] = str(int(parts[-1]) - 1)
            prev["middleware"][0]["version"] = ".".join(parts)
    prev["security"]["firewall"]["status"] = "enabled"
    return prev


_CHANGED_HOSTS = {"op-web01", "op-was01", "v1-was01", "v1-cache01", "v2-mq01", "V3-WIN01", "v4-app01"}


def clear_samples(db: Session) -> dict:
    ids = db.scalars(select(Server.id).where(Server.data_source == "sample")).all()
    db.execute(delete(Agent).where(Agent.data_source == "sample"))
    for sid in ids:
        db.delete(db.get(Server, sid))
    db.flush()
    db.execute(delete(TopologyLink).where(TopologyLink.data_source == "sample"))
    db.execute(delete(DiscoveredHost).where(DiscoveredHost.data_source == "sample"))
    in_use = select(Server.subnet_id).where(Server.subnet_id.is_not(None))
    db.execute(delete(Subnet).where(Subnet.data_source == "sample", Subnet.id.not_in(in_use)))
    db.commit()
    return {"servers_removed": len(ids)}


def load_samples(db: Session) -> dict:
    clear_samples(db)
    envs = {e.code: e for e in db.scalars(select(Environment))}
    now = utcnow()
    created = []
    for spec in SPECS:
        env = envs.get(spec["env"])
        if env is None:
            continue
        payload = build_payload(spec)
        server = Server(asset_key=payload["asset_key"], hostname=spec["host"], environment_id=env.id, data_source="sample")
        db.add(server)
        db.flush()
        created.append((spec, server, payload))
        first = _previous_state(payload) if spec["host"] in _CHANGED_HOSTS else payload
        ingest_inventory(db, server, None, first, payload_sha256=None, payload_bytes=None, integrity_verified=False,
                         data_source="sample", run_post_processing=False)
    db.flush()
    # second pass: all peers exist now, so links resolve; changed hosts produce change history
    for spec, server, payload in created:
        ingest_inventory(db, server, None, payload, payload_sha256=None, payload_bytes=None, integrity_verified=False,
                         data_source="sample", run_post_processing=True)
        health = spec.get("health", "online")
        if health == "none":
            continue  # a server known without an agent (e.g. registered before agent rollout)
        seen = now - (timedelta(minutes=3) if health == "online" else timedelta(days=2, hours=5))
        db.add(Agent(
            agent_uid=str(uuid.uuid4()), server_id=server.id, environment_id=server.environment_id, hostname=spec["host"],
            secret_enc=encrypt(new_agent_secret()), version="sample", os_family=server.os_family, health=health,
            last_seen_at=seen, last_collect_at=seen, data_source="sample",
            last_error="샘플: 2일 전부터 통신 없음" if health == "offline" else None,
        ))
    db.commit()
    return {"servers": len(created)}


if __name__ == "__main__":
    from .bootstrap import init_db
    from .database import SessionLocal

    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd not in ("load", "clear"):
        print(__doc__)
        sys.exit(2)
    init_db()
    with SessionLocal() as session:
        print(load_samples(session) if cmd == "load" else clear_samples(session))
