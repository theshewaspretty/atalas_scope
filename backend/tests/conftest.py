"""Test setup: every test session runs against a throw-away SQLite database."""
import os
import sys
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="infra_inv_test_"))
os.environ["INFRA_DATABASE_URL"] = f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["INFRA_SCHEDULER_ENABLED"] = "false"
os.environ["INFRA_INITIAL_ADMIN_PASSWORD"] = "Test-Admin-Pass-1!"
os.environ["INFRA_SECRET_KEY"] = "test-secret-key-test-secret-key-test-secret-key"
os.environ["INFRA_ENCRYPTION_KEY"] = "b1Y0c2x4TnVkZ0xQa2Z2R0hXb0tqV2x5c1Z0U2p6d0E="

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _init_db():
    from app.bootstrap import init_db

    init_db()
    yield


@pytest.fixture()
def db():
    from app.database import SessionLocal

    with SessionLocal() as session:
        yield session


def make_payload(hostname="web01", ip="10.10.1.11", **over) -> dict:
    payload = {
        "schema_version": 1,
        "agent_version": "1.0.0",
        "collected_at": "2026-12-18T01:00:00Z",
        "duration_ms": 1200,
        "asset_key": f"test:{hostname}",
        "errors": [],
        "system": {
            "hostname": hostname, "fqdn": f"{hostname}.corp.local", "os_family": "linux",
            "os_name": "Rocky Linux 9.4 (Blue Onyx)", "os_distribution": "rocky", "os_version": "9.4",
            "kernel_version": "5.14.0-427.13.1.el9_4.x86_64", "architecture": "x86_64",
            "boot_time": "2026-12-01T00:00:00Z", "uptime_seconds": 1468800,
        },
        "hardware": {
            "cpu_model": "Intel(R) Xeon(R) Gold 6248R", "cpu_sockets": 2, "cpu_physical_cores": 8,
            "cpu_logical_cores": 16, "memory_total_mb": 32768, "swap_total_mb": 4096,
            "disks": [{"device": "/dev/sda", "model": "VMware Virtual disk", "size_gb": 200}],
            "filesystems": [{"device": "/dev/mapper/rl-root", "mountpoint": "/", "fstype": "xfs",
                             "total_gb": 180, "used_gb": 42.5, "use_pct": 23.6}],
        },
        "network": {
            "primary_ip": ip,
            "interfaces": [
                {"name": "ens192", "mac": "00:50:56:aa:bb:01", "is_up": True, "mtu": 1500, "speed_mbps": 10000,
                 "addresses": [{"address": ip, "prefix": 24}]},
                {"name": "lo", "mac": None, "is_up": True, "addresses": [{"address": "127.0.0.1", "prefix": 8}]},
            ],
            "default_gateway": "10.10.1.1", "dns_servers": ["10.10.0.2"],
            "routes": [{"destination": "0.0.0.0/0", "gateway": "10.10.1.1", "interface": "ens192", "metric": 100}],
            "listening_ports": [
                {"protocol": "tcp", "address": "0.0.0.0", "port": 80, "pid": 900, "process": "nginx"},
                {"protocol": "tcp", "address": "0.0.0.0", "port": 22, "pid": 700, "process": "sshd"},
            ],
            "connections": [],
        },
        "processes": [
            {"pid": 900, "ppid": 1, "name": "nginx", "username": "root", "exe": "/usr/sbin/nginx",
             "cmdline": "nginx: master process /usr/sbin/nginx --password=hunter2", "memory_mb": 12.5},
        ],
        "services": [{"name": "nginx.service", "display_name": "nginx", "status": "running", "start_type": "enabled"}],
        "packages": [
            {"name": "nginx", "version": "1.20.1-14.el9", "arch": "x86_64", "source": "rpm"},
            {"name": "openssl", "version": "3.0.7-27.el9", "arch": "x86_64", "source": "rpm"},
        ],
        "accounts": {"users": [{"name": "root", "uid": 0, "is_admin": True, "shell": "/bin/bash"}],
                     "groups": [{"name": "wheel", "gid": 10, "members": ["ops"], "is_admin": True}]},
        "security": {"firewall": {"status": "enabled", "engine": "firewalld"},
                     "settings": {"selinux": "enforcing", "ssh_permit_root_login": "no"}},
        "middleware": [
            {"product": "nginx", "display_name": "Nginx", "version": "1.20.1", "install_path": "/etc/nginx",
             "exe_path": "/usr/sbin/nginx", "install_source": "binary", "status": "running", "pid": 900,
             "run_user": "root", "ports": [80], "config_path": "/etc/nginx/nginx.conf",
             "references": [{"type": "proxy_pass", "host": "10.10.2.21", "port": 8080,
                             "raw": "proxy_pass http://10.10.2.21:8080"}],
             "detection_methods": ["process", "binary_version", "config"]},
        ],
        "databases": [],
    }
    payload.update(over)
    return payload
