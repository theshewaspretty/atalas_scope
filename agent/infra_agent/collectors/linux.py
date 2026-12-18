"""Linux collector (RHEL, CentOS, Rocky, AlmaLinux, Oracle Linux, Ubuntu, Debian, SUSE).

Reads /etc, /proc, /sys and runs read-only query commands only:
rpm -qa, dpkg-query -W, systemctl list-units / list-unit-files / is-active, systemd-detect-virt.
/etc/shadow and other credential stores are never opened.
"""
from __future__ import annotations

import glob
import hashlib
import os
import re
import socket
import struct

from ..util import read_text, run, which

_ADMIN_GROUPS = {"root", "wheel", "sudo", "admin"}


def _os_release() -> dict:
    out = {}
    for line in (read_text("/etc/os-release") or read_text("/usr/lib/os-release") or "").splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def asset_key() -> str | None:
    mid = (read_text("/etc/machine-id") or read_text("/var/lib/dbus/machine-id") or "").strip()
    return hashlib.sha256(f"linux:{mid}".encode()).hexdigest()[:40] if mid else None


def _dmi(name: str) -> str | None:
    value = (read_text(f"/sys/class/dmi/id/{name}") or "").strip()
    return value if value and value.lower() not in ("none", "not specified", "to be filled by o.e.m.", "default string") else None


def collect_system() -> dict:
    rel = _os_release()
    out = {
        "os_family": "linux",
        "os_name": rel.get("PRETTY_NAME") or rel.get("NAME"),
        "os_distribution": (rel.get("ID") or "").lower() or None,
        "os_version": rel.get("VERSION_ID"),
        "os_build": rel.get("BUILD_ID") or rel.get("VERSION"),
        "kernel_version": os.uname().release,
        "manufacturer": _dmi("sys_vendor"),
        "model": _dmi("product_name"),
        "serial_number": _dmi("product_serial"),  # readable by root only
    }
    virt = None
    if which("systemd-detect-virt"):
        v = (run(["systemd-detect-virt"], timeout=5) or "").strip().splitlines()
        virt = v[0] if v else None
    if not virt or virt == "none":
        blob = f"{out['manufacturer'] or ''} {out['model'] or ''}".lower()
        virt = next((name for key, name in (("vmware", "vmware"), ("kvm", "kvm"), ("qemu", "kvm"), ("amazon", "amazon"),
                                            ("microsoft", "microsoft"), ("xen", "xen"), ("virtualbox", "oracle"),
                                            ("google", "google")) if key in blob), "none" if virt == "none" else None)
    out["virtualization"] = "physical" if virt == "none" else virt
    return out


def collect_hardware() -> dict:
    cpuinfo = read_text("/proc/cpuinfo") or ""
    model = re.search(r"^model name\s*:\s*(.+)$", cpuinfo, re.M) or re.search(r"^Model\s*:\s*(.+)$", cpuinfo, re.M)
    sockets = set(re.findall(r"^physical id\s*:\s*(\d+)$", cpuinfo, re.M))
    disks = []
    for path in sorted(glob.glob("/sys/block/*")):
        name = os.path.basename(path)
        if name.startswith(("loop", "ram", "dm-", "sr", "fd", "zram", "md")):
            continue
        try:
            sectors = int((read_text(f"{path}/size") or "0").strip())
        except ValueError:
            continue
        if sectors <= 0:
            continue
        rotational = (read_text(f"{path}/queue/rotational") or "").strip()
        disks.append({
            "device": f"/dev/{name}",
            "model": ((read_text(f"{path}/device/model") or "").strip() or None),
            "serial": ((read_text(f"{path}/device/serial") or "").strip() or None),
            "media_type": {"0": "SSD", "1": "HDD"}.get(rotational),
            "size_gb": round(sectors * 512 / 1024**3, 2),
        })
    return {"cpu_model": model.group(1).strip() if model else None, "cpu_sockets": len(sockets) or None, "disks": disks}


def collect_network() -> dict:
    routes, gateway = [], None
    for line in (read_text("/proc/net/route") or "").splitlines()[1:]:
        f = line.split()
        if len(f) < 8:
            continue
        try:
            dest = socket.inet_ntoa(struct.pack("<L", int(f[1], 16)))
            gw = socket.inet_ntoa(struct.pack("<L", int(f[2], 16)))
            mask = socket.inet_ntoa(struct.pack("<L", int(f[7], 16)))
            prefix = bin(struct.unpack(">L", socket.inet_aton(mask))[0]).count("1")
            metric = int(f[6])
        except (ValueError, OSError, struct.error):
            continue
        routes.append({"destination": f"{dest}/{prefix}", "gateway": None if gw == "0.0.0.0" else gw,
                       "interface": f[0], "metric": metric})
        if dest == "0.0.0.0" and prefix == 0 and gw != "0.0.0.0" and gateway is None:
            gateway = gw
    dns = re.findall(r"^\s*nameserver\s+(\S+)", read_text("/etc/resolv.conf") or "", re.M)
    return {"routes": routes, "default_gateway": gateway, "dns_servers": dns}


def collect_packages() -> tuple[list[dict], str | None]:
    if which("rpm"):
        fmt = r"%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\t%{INSTALLTIME}\n"
        out = run(["rpm", "-qa", "--qf", fmt], timeout=120, merge_stderr=False)
        if out is None:
            return [], "rpm -qa 실행 실패"
        import datetime

        pkgs = []
        for line in out.splitlines():
            f = line.split("\t")
            if len(f) < 6 or f[0] == "gpg-pubkey":
                continue
            version = f"{f[1]}:{f[2]}" if f[1] not in ("0", "(none)", "") else f[2]
            try:
                date = datetime.date.fromtimestamp(int(f[5])).isoformat()
            except ValueError:
                date = None
            pkgs.append({"name": f[0], "version": version, "arch": f[3] if f[3] != "(none)" else None,
                         "vendor": f[4] if f[4] != "(none)" else None, "source": "rpm", "install_date": date})
        return pkgs, None
    if which("dpkg-query"):
        fmt = r"${Package}\t${Version}\t${Architecture}\t${Maintainer}\t${db:Status-Abbrev}\n"
        out = run(["dpkg-query", "-W", "-f", fmt], timeout=120, merge_stderr=False)
        if out is None:
            return [], "dpkg-query 실행 실패"
        pkgs = []
        for line in out.splitlines():
            f = line.split("\t")
            if len(f) < 5 or not f[4].startswith("ii"):
                continue
            pkgs.append({"name": f[0], "version": f[1], "arch": f[2], "vendor": f[3] or None, "source": "dpkg"})
        return pkgs, None
    return [], "지원하는 패키지 관리자(rpm/dpkg)를 찾을 수 없음"


def collect_services() -> tuple[list[dict], str | None]:
    if not which("systemctl"):
        return [], "systemctl 없음(systemd 미사용 시스템)"
    units = run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager"], timeout=30,
                merge_stderr=False)
    if units is None:
        return [], "systemctl list-units 실행 실패"
    start_types = {}
    files = run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"], timeout=30, merge_stderr=False)
    for line in (files or "").splitlines():
        f = line.split()
        if len(f) >= 2:
            start_types[f[0]] = f[1]
    out = []
    for line in units.splitlines():
        f = line.split(None, 4)
        if len(f) < 4 or not f[0].endswith(".service"):
            continue
        active, sub = f[2], f[3]
        status = "running" if sub == "running" else ("failed" if active == "failed" else ("exited" if sub == "exited" else "stopped"))
        out.append({"name": f[0], "display_name": f[4].strip() if len(f) > 4 else None, "status": status,
                    "start_type": start_types.get(f[0])})
    return out, None


def collect_accounts() -> dict:
    groups, admin_users, gid_names = [], {"root"}, {}
    for line in (read_text("/etc/group") or "").splitlines():
        f = line.split(":")
        if len(f) < 4:
            continue
        members = [m for m in f[3].split(",") if m]
        gid_names[f[2]] = f[0]
        is_admin = f[0] in _ADMIN_GROUPS
        if is_admin:
            admin_users.update(members)
        groups.append({"name": f[0], "gid": f[2], "members": members, "is_admin": is_admin})
    users = []
    for line in (read_text("/etc/passwd") or "").splitlines():
        f = line.split(":")
        if len(f) < 7:
            continue
        users.append({
            "name": f[0], "uid": f[2], "gid": gid_names.get(f[3], f[3]), "description": f[4] or None, "home": f[5],
            "shell": f[6],
            "is_admin": f[2] == "0" or f[0] in admin_users or gid_names.get(f[3]) in _ADMIN_GROUPS,
            # account lock state lives in /etc/shadow, which the agent never reads
            "disabled": None,
        })
    return {"users": users, "groups": groups}


def _active(unit: str) -> bool:
    return (run(["systemctl", "is-active", unit], timeout=5, merge_stderr=False) or "").strip() == "active"


def collect_security() -> dict:
    engines = []
    if which("systemctl"):
        for unit, name in (("firewalld", "firewalld"), ("ufw", "ufw"), ("nftables", "nftables"), ("iptables", "iptables")):
            if _active(unit):
                if name == "ufw" and "ENABLED=yes" not in (read_text("/etc/ufw/ufw.conf") or ""):
                    continue
                engines.append(name)
    firewall = {"status": "enabled" if engines else "disabled", "engine": ", ".join(engines) or None,
                "note": None if engines else "활성화된 방화벽 서비스(firewalld/ufw/nftables/iptables)를 찾지 못함"}

    settings: dict = {}
    enforce = (read_text("/sys/fs/selinux/enforce") or "").strip()
    if enforce in ("0", "1"):
        settings["selinux"] = "enforcing" if enforce == "1" else "permissive"
    else:
        m = re.search(r"^\s*SELINUX\s*=\s*(\w+)", read_text("/etc/selinux/config") or "", re.M)
        settings["selinux"] = "disabled" if m or os.path.isdir("/etc/selinux") else "n/a"
    if os.path.isdir("/sys/kernel/security/apparmor"):
        settings["apparmor"] = "enabled"

    sshd = read_text("/etc/ssh/sshd_config") or ""
    for extra in sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
        sshd = (read_text(extra) or "") + "\n" + sshd  # drop-ins take precedence (first match wins)
    for key, label in (("PermitRootLogin", "ssh_permit_root_login"), ("PasswordAuthentication", "ssh_password_authentication"),
                       ("PermitEmptyPasswords", "ssh_permit_empty_passwords"), ("Port", "ssh_port")):
        m = re.search(rf"^\s*{key}\s+(\S+)", sshd, re.M | re.I)
        if m:
            settings[label] = m.group(1)
    defs = read_text("/etc/login.defs") or ""
    for key in ("PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_MIN_LEN", "PASS_WARN_AGE"):
        m = re.search(rf"^\s*{key}\s+(\S+)", defs, re.M)
        if m:
            settings[key.lower()] = m.group(1)
    return {"firewall": firewall, "settings": settings}
