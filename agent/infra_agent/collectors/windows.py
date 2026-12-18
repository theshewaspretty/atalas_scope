"""Windows collector (Windows Server 2012 R2 / 2016 / 2019 / 2022 / 2025, Windows 10/11).

Sources: registry (read), psutil service API and ONE fixed read-only PowerShell
script (CIM queries). Nothing is modified; no credential store (SAM, LSA, DPAPI)
is accessed.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform

import psutil

from ..util import mask_secrets, reg_subkeys, reg_values, run

_CV = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"

# Fixed script: read-only CIM / ADSI queries, compatible with PowerShell 4.0 (2012 R2) and later.
_PS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$r = @{}
$r.bios = Get-CimInstance Win32_BIOS | Select-Object SerialNumber
$r.cs = Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, HypervisorPresent, Domain, PartOfDomain
$r.cpu = @(Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors)
$r.disks = @(Get-CimInstance Win32_DiskDrive | Select-Object DeviceID, Model, SerialNumber, Size, MediaType)
$r.routes = @(Get-CimInstance Win32_IP4RouteTable | Select-Object Destination, Mask, NextHop, Metric1, InterfaceIndex)
$r.nics = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Select-Object InterfaceIndex, Description, DefaultIPGateway, DNSServerSearchOrder)
$r.adapters = @(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.NetConnectionID } | Select-Object InterfaceIndex, NetConnectionID)
$r.hotfix = @(Get-CimInstance Win32_QuickFixEngineering | Select-Object HotFixID, Description, InstalledOn)
$r.users = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Select-Object Name, SID, Disabled, Description, PasswordRequired)
$r.groups = @(Get-CimInstance Win32_Group -Filter 'LocalAccount=True' | Select-Object Name, SID, Description)
$admins = @()
$g = Get-CimInstance Win32_Group -Filter "LocalAccount=True AND SID='S-1-5-32-544'"
if ($g) {
  try { $admins = @(([ADSI]("WinNT://./" + $g.Name + ",group")).psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) }) } catch {}
}
$r.admins = $admins
$r | ConvertTo-Json -Depth 4 -Compress
"""


def asset_key() -> str | None:
    guid = reg_values(r"SOFTWARE\Microsoft\Cryptography").get("MachineGuid")
    return hashlib.sha256(f"windows:{guid}".encode()).hexdigest()[:40] if guid else None


def _powershell() -> tuple[dict, str | None]:
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    out = run([exe, "-NoProfile", "-NonInteractive", "-Command", _PS_SCRIPT], timeout=120, merge_stderr=False)
    if not out:
        return {}, "PowerShell CIM 조회 실패(하드웨어 상세/라우팅/계정/핫픽스 일부 누락)"
    try:
        start = out.index("{")
        return json.loads(out[start:]), None
    except ValueError:
        return {}, "PowerShell 출력 해석 실패"


def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def collect_system(ps: dict) -> dict:
    cv = reg_values(_CV)
    build = str(cv.get("CurrentBuildNumber") or cv.get("CurrentBuild") or "")
    ubr = cv.get("UBR")
    major = cv.get("CurrentMajorVersionNumber")
    minor = cv.get("CurrentMinorVersionNumber")
    if major is None:  # Windows 8.1 / Server 2012 R2 and older
        version_prefix = str(cv.get("CurrentVersion") or platform.version().rsplit(".", 1)[0])
    else:
        version_prefix = f"{major}.{minor}"
    name = str(cv.get("ProductName") or f"Windows {platform.release()}")
    # the registry still says "Windows 10" on Windows 11 clients
    if name.startswith("Windows 10") and build.isdigit() and int(build) >= 22000:
        name = name.replace("Windows 10", "Windows 11", 1)
    if not name.lower().startswith("microsoft"):
        name = f"Microsoft {name}"
    display = cv.get("DisplayVersion") or cv.get("ReleaseId")
    cs = ps.get("cs") or {}
    bios = ps.get("bios") or {}
    model = cs.get("Model")
    blob = f"{cs.get('Manufacturer') or ''} {model or ''}".lower()
    virt = next((v for k, v in (("vmware", "vmware"), ("virtualbox", "oracle"), ("kvm", "kvm"), ("qemu", "kvm"),
                                ("xen", "xen"), ("amazon", "amazon"), ("google", "google"),
                                ("virtual machine", "microsoft")) if k in blob), None)
    if cs and virt is None:
        virt = "physical"
    return {
        "os_family": "windows",
        "os_name": name,
        "os_distribution": "windows",
        "os_version": f"{version_prefix}.{build}" + (f" ({display})" if display else ""),
        "os_build": f"{version_prefix}.{build}" + (f".{ubr}" if ubr is not None else ""),
        "kernel_version": f"{version_prefix}.{build}" + (f".{ubr}" if ubr is not None else ""),
        "manufacturer": cs.get("Manufacturer"),
        "model": model,
        "serial_number": bios.get("SerialNumber"),
        "virtualization": virt,
    }


def collect_hardware(ps: dict) -> dict:
    cpus = _as_list(ps.get("cpu"))
    disks = []
    for d in _as_list(ps.get("disks")):
        try:
            size = round(int(d.get("Size") or 0) / 1024**3, 2)
        except (TypeError, ValueError):
            size = None
        disks.append({"device": d.get("DeviceID"), "model": (d.get("Model") or "").strip() or None,
                      "serial": (d.get("SerialNumber") or "").strip() or None, "media_type": d.get("MediaType"),
                      "size_gb": size})
    out = {"disks": disks}
    if cpus:
        out["cpu_model"] = (cpus[0].get("Name") or "").strip() or None
        out["cpu_sockets"] = len(cpus)
    else:
        out["cpu_model"] = reg_values(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0").get("ProcessorNameString")
    return out


def collect_network(ps: dict) -> dict:
    # same interface names as the NIC list (connection name, e.g. "Ethernet0")
    index_names = {a.get("InterfaceIndex"): a.get("NetConnectionID") for a in _as_list(ps.get("adapters"))}
    routes, gateway, best_metric = [], None, None
    for r in _as_list(ps.get("routes")):
        dest, mask, hop = r.get("Destination"), r.get("Mask"), r.get("NextHop")
        if not dest or not mask:
            continue
        try:
            import ipaddress

            prefix = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
        except ValueError:
            continue
        metric = r.get("Metric1")
        routes.append({"destination": f"{dest}/{prefix}", "gateway": None if hop in (None, "0.0.0.0") else hop,
                       "interface": index_names.get(r.get("InterfaceIndex")) or str(r.get("InterfaceIndex") or ""),
                       "metric": metric})
        if dest == "0.0.0.0" and prefix == 0 and hop not in (None, "0.0.0.0"):
            if best_metric is None or (metric is not None and metric < best_metric):
                gateway, best_metric = hop, metric
    dns = []
    for nic in _as_list(ps.get("nics")):
        for d in _as_list(nic.get("DNSServerSearchOrder")):
            if d and d not in dns:
                dns.append(d)
        if gateway is None:
            gws = [g for g in _as_list(nic.get("DefaultIPGateway")) if g and ":" not in g]
            gateway = gws[0] if gws else None
    out = {"default_gateway": gateway, "dns_servers": dns}
    if ps.get("routes") is not None:
        out["routes"] = routes
    return out


def collect_services() -> list[dict]:
    out = []
    for svc in psutil.win_service_iter():
        try:
            info = svc.as_dict()
        except (psutil.Error, OSError):
            continue
        out.append({
            "name": info.get("name"), "display_name": info.get("display_name"), "status": info.get("status"),
            "start_type": info.get("start_type"), "run_as": info.get("username"),
            "exe_path": mask_secrets(info.get("binpath")),
        })
    return out


def collect_software() -> list[dict]:
    """Installed programs from the Uninstall registry keys (64-bit and 32-bit views)."""
    out, seen = [], set()
    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    for view64 in (True, False):
        for sub in reg_subkeys(base, view64):
            v = reg_values(f"{base}\\{sub}", view64)
            name = v.get("DisplayName")
            if not name or v.get("SystemComponent") == 1 or v.get("ParentKeyName"):
                continue
            version = v.get("DisplayVersion")
            key = (name, version)
            if key in seen:
                continue
            seen.add(key)
            date = str(v.get("InstallDate") or "")
            out.append({
                "name": str(name), "version": str(version) if version is not None else None,
                "vendor": v.get("Publisher"), "source": "registry",
                "arch": "x64" if view64 else "x86",
                "install_date": f"{date[:4]}-{date[4:6]}-{date[6:8]}" if len(date) == 8 and date.isdigit() else None,
                "install_location": v.get("InstallLocation") or None,
            })
    return out


def collect_hotfixes(ps: dict) -> list[dict]:
    out = []
    for h in _as_list(ps.get("hotfix")):
        kb = h.get("HotFixID")
        if not kb:
            continue
        installed = h.get("InstalledOn")
        date = None
        if isinstance(installed, dict):  # serialised DateTime
            installed = installed.get("value") or installed.get("DateTime")
        if isinstance(installed, str):
            import re

            m = re.search(r"/Date\((\d+)\)/", installed)
            if m:
                import datetime

                date = datetime.datetime.fromtimestamp(int(m.group(1)) / 1000, datetime.timezone.utc).date().isoformat()
        out.append({"name": kb, "version": None, "vendor": "Microsoft", "source": "hotfix",
                    "install_date": date, "install_location": h.get("Description")})
    return out


def collect_accounts(ps: dict) -> dict | None:
    if ps.get("users") is None and ps.get("groups") is None:
        return None
    admins = {str(a).lower() for a in _as_list(ps.get("admins"))}
    users = [
        {"name": u.get("Name"), "sid": u.get("SID"), "disabled": u.get("Disabled"), "description": u.get("Description"),
         "is_admin": str(u.get("Name") or "").lower() in admins}
        for u in _as_list(ps.get("users"))
    ]
    groups = [
        {"name": g.get("Name"), "sid": g.get("SID"), "description": g.get("Description"),
         "is_admin": g.get("SID") == "S-1-5-32-544",
         "members": sorted(_as_list(ps.get("admins"))) if g.get("SID") == "S-1-5-32-544" else []}
        for g in _as_list(ps.get("groups"))
    ]
    return {"users": users, "groups": groups}


def collect_security() -> dict:
    fw_base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"
    profiles = {}
    for key, label in (("DomainProfile", "Domain"), ("StandardProfile", "Private"), ("PublicProfile", "Public")):
        value = reg_values(f"{fw_base}\\{key}").get("EnableFirewall")
        if value is not None:
            profiles[label] = bool(value)
    if not profiles:
        status = "unknown"
    elif all(profiles.values()):
        status = "enabled"
    elif any(profiles.values()):
        status = "partial"
    else:
        status = "disabled"
    firewall = {"status": status, "engine": "Windows Defender Firewall", "profiles": profiles}

    settings: dict = {}
    pol = reg_values(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System")
    if "EnableLUA" in pol:
        settings["uac_enabled"] = bool(pol["EnableLUA"])
    ts = reg_values(r"SYSTEM\CurrentControlSet\Control\Terminal Server")
    if "fDenyTSConnections" in ts:
        settings["rdp_enabled"] = not bool(ts["fDenyTSConnections"])
    rdp = reg_values(r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp")
    if "UserAuthentication" in rdp:
        settings["rdp_nla_required"] = bool(rdp["UserAuthentication"])
    if "PortNumber" in rdp:
        settings["rdp_port"] = rdp["PortNumber"]
    smb = reg_values(r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters")
    if "SMB1" in smb:
        settings["smb1_enabled"] = bool(smb["SMB1"])
    defender = reg_values(r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection")
    if "DisableRealtimeMonitoring" in defender:
        settings["defender_realtime"] = not bool(defender["DisableRealtimeMonitoring"])
    au = reg_values(r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU")
    if "NoAutoUpdate" in au:
        settings["windows_update_auto"] = not bool(au["NoAutoUpdate"])
    lsa = reg_values(r"SYSTEM\CurrentControlSet\Control\Lsa")
    if "LimitBlankPasswordUse" in lsa:
        settings["limit_blank_password_use"] = bool(lsa["LimitBlankPasswordUse"])
    return {"firewall": firewall, "settings": settings}


def powershell_data() -> tuple[dict, str | None]:
    return _powershell()
