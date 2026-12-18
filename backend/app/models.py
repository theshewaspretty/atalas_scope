"""Database schema (SQLAlchemy 2.0).

Conventions
-----------
* All timestamps are naive UTC.
* ``data_source`` separates real collected data from test fixtures:
  ``agent`` | ``cloud_api`` | ``manual`` | ``agent_derived`` | ``sample``.
* Per-server child tables hold the *current* state; history lives in
  ``collection_snapshots`` (raw payload) and ``asset_changes`` (diff).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base

BigIntPK = BigInteger().with_variant(Integer, "sqlite")


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _pk() -> Mapped[int]:
    return mapped_column(BigIntPK, primary_key=True, autoincrement=True)


def _server_fk() -> Mapped[int]:
    return mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), index=True)


# --------------------------------------------------------------------------
# Access control / audit
# --------------------------------------------------------------------------
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = _pk()
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(128))
    full_name: Mapped[str | None] = mapped_column(String(128))
    email: Mapped[str | None] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # admin|operator|viewer
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = _pk()
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    username: Mapped[str | None] = mapped_column(String(64), index=True)
    role: Mapped[str | None] = mapped_column(String(16))
    category: Mapped[str] = mapped_column(String(24), index=True)  # auth|change|data_access|agent
    action: Mapped[str] = mapped_column(String(64))
    method: Mapped[str | None] = mapped_column(String(8))
    path: Mapped[str | None] = mapped_column(String(512))
    status_code: Mapped[int | None] = mapped_column(Integer)
    client_ip: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[dict | None] = mapped_column(JSON)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


# --------------------------------------------------------------------------
# Environments (on-prem / VPC) and subnets
# --------------------------------------------------------------------------
class Environment(Base):
    __tablename__ = "environments"
    id: Mapped[int] = _pk()
    code: Mapped[str] = mapped_column(String(32), unique=True)
    name: Mapped[str] = mapped_column(String(128))
    env_type: Mapped[str] = mapped_column(String(16))  # onprem|cloud
    provider: Mapped[str | None] = mapped_column(String(32))  # aws|azure|gcp|ncp|...
    region: Mapped[str | None] = mapped_column(String(64))
    cloud_vpc_id: Mapped[str | None] = mapped_column(String(128), index=True)
    cidr: Mapped[str | None] = mapped_column(String(64))
    description: Mapped[str | None] = mapped_column(Text)
    sort_order: Mapped[int] = mapped_column(Integer, default=0)
    data_source: Mapped[str] = mapped_column(String(16), default="manual")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    subnets: Mapped[list[Subnet]] = relationship(back_populates="environment", cascade="all, delete-orphan")


class Subnet(Base):
    __tablename__ = "subnets"
    __table_args__ = (UniqueConstraint("environment_id", "cidr", name="uq_subnet_env_cidr"),)
    id: Mapped[int] = _pk()
    environment_id: Mapped[int] = mapped_column(ForeignKey("environments.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    cidr: Mapped[str] = mapped_column(String(64))
    cloud_subnet_id: Mapped[str | None] = mapped_column(String(128))
    zone: Mapped[str | None] = mapped_column(String(64))
    data_source: Mapped[str] = mapped_column(String(16), default="manual")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    environment: Mapped[Environment] = relationship(back_populates="subnets")


# --------------------------------------------------------------------------
# Agents
# --------------------------------------------------------------------------
class EnrollmentToken(Base):
    __tablename__ = "enrollment_tokens"
    id: Mapped[int] = _pk()
    name: Mapped[str] = mapped_column(String(128))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    token_prefix: Mapped[str] = mapped_column(String(16))
    environment_id: Mapped[int | None] = mapped_column(ForeignKey("environments.id", ondelete="SET NULL"))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime)
    max_uses: Mapped[int | None] = mapped_column(Integer)
    used_count: Mapped[int] = mapped_column(Integer, default=0)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[int] = _pk()
    agent_uid: Mapped[str] = mapped_column(String(36), unique=True, index=True)
    server_id: Mapped[int | None] = mapped_column(ForeignKey("servers.id", ondelete="SET NULL"), index=True)
    environment_id: Mapped[int | None] = mapped_column(ForeignKey("environments.id", ondelete="SET NULL"))
    hostname: Mapped[str | None] = mapped_column(String(255))
    secret_enc: Mapped[str] = mapped_column(Text)  # Fernet-encrypted HMAC secret
    version: Mapped[str | None] = mapped_column(String(32))
    os_family: Mapped[str | None] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="active")  # active|revoked
    health: Mapped[str] = mapped_column(String(16), default="never")  # online|offline|never|revoked
    collect_interval_sec: Mapped[int] = mapped_column(Integer, default=3600)
    heartbeat_sec: Mapped[int | None] = mapped_column(Integer)  # reported by the agent (daemon mode)
    enrolled_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_collect_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_ip: Mapped[str | None] = mapped_column(String(64))
    last_error: Mapped[str | None] = mapped_column(Text)
    data_source: Mapped[str] = mapped_column(String(16), default="agent")  # agent|sample

    server: Mapped[Server | None] = relationship(back_populates="agents")


# --------------------------------------------------------------------------
# Servers and current inventory state
# --------------------------------------------------------------------------
class Server(Base):
    __tablename__ = "servers"
    id: Mapped[int] = _pk()
    asset_key: Mapped[str] = mapped_column(String(128), unique=True)  # stable machine identity
    hostname: Mapped[str] = mapped_column(String(255), index=True)
    fqdn: Mapped[str | None] = mapped_column(String(255))
    environment_id: Mapped[int | None] = mapped_column(ForeignKey("environments.id", ondelete="SET NULL"), index=True)
    subnet_id: Mapped[int | None] = mapped_column(ForeignKey("subnets.id", ondelete="SET NULL"), index=True)
    primary_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    primary_mac: Mapped[str | None] = mapped_column(String(32))
    # OS
    os_family: Mapped[str | None] = mapped_column(String(16), index=True)  # windows|linux
    os_name: Mapped[str | None] = mapped_column(String(255))
    os_distribution: Mapped[str | None] = mapped_column(String(64))
    os_version: Mapped[str | None] = mapped_column(String(128))
    os_build: Mapped[str | None] = mapped_column(String(128))
    kernel_version: Mapped[str | None] = mapped_column(String(255))
    architecture: Mapped[str | None] = mapped_column(String(32))
    timezone: Mapped[str | None] = mapped_column(String(64))
    boot_time: Mapped[datetime | None] = mapped_column(DateTime)
    uptime_seconds: Mapped[int | None] = mapped_column(BigInteger)
    # Hardware
    manufacturer: Mapped[str | None] = mapped_column(String(128))
    model: Mapped[str | None] = mapped_column(String(128))
    serial_number: Mapped[str | None] = mapped_column(String(128))
    virtualization: Mapped[str | None] = mapped_column(String(64))
    cpu_model: Mapped[str | None] = mapped_column(String(255))
    cpu_sockets: Mapped[int | None] = mapped_column(Integer)
    cpu_cores: Mapped[int | None] = mapped_column(Integer)
    cpu_logical: Mapped[int | None] = mapped_column(Integer)
    memory_total_mb: Mapped[int | None] = mapped_column(BigInteger)
    swap_total_mb: Mapped[int | None] = mapped_column(BigInteger)
    disk_total_gb: Mapped[float | None] = mapped_column(Float)
    # Network summary
    default_gateway: Mapped[str | None] = mapped_column(String(64))
    dns_servers: Mapped[list | None] = mapped_column(JSON)
    # Security
    firewall_status: Mapped[str | None] = mapped_column(String(32))  # enabled|disabled|partial|unknown
    firewall_detail: Mapped[dict | None] = mapped_column(JSON)
    security_settings: Mapped[dict | None] = mapped_column(JSON)
    # Cloud linkage
    cloud_instance_id: Mapped[str | None] = mapped_column(String(128), index=True)
    # Lifecycle
    data_source: Mapped[str] = mapped_column(String(16), default="agent", index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_collected_at: Mapped[datetime | None] = mapped_column(DateTime)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    environment: Mapped[Environment | None] = relationship()
    subnet: Mapped[Subnet | None] = relationship()
    agents: Mapped[list[Agent]] = relationship(back_populates="server")


class ServerDisk(Base):
    __tablename__ = "server_disks"
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    device: Mapped[str] = mapped_column(String(255))
    model: Mapped[str | None] = mapped_column(String(255))
    serial: Mapped[str | None] = mapped_column(String(128))
    media_type: Mapped[str | None] = mapped_column(String(32))
    size_gb: Mapped[float | None] = mapped_column(Float)


class ServerFilesystem(Base):
    __tablename__ = "server_filesystems"
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    mountpoint: Mapped[str] = mapped_column(String(512))
    device: Mapped[str | None] = mapped_column(String(512))
    fstype: Mapped[str | None] = mapped_column(String(32))
    total_gb: Mapped[float | None] = mapped_column(Float)
    used_gb: Mapped[float | None] = mapped_column(Float)
    use_pct: Mapped[float | None] = mapped_column(Float)


class ServerInterface(Base):
    """One row per (interface, address)."""

    __tablename__ = "server_interfaces"
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    name: Mapped[str] = mapped_column(String(255))
    mac: Mapped[str | None] = mapped_column(String(32))
    family: Mapped[str | None] = mapped_column(String(8))  # ipv4|ipv6
    address: Mapped[str | None] = mapped_column(String(64), index=True)
    prefix: Mapped[int | None] = mapped_column(Integer)
    netmask: Mapped[str | None] = mapped_column(String(64))
    network_cidr: Mapped[str | None] = mapped_column(String(64))
    is_up: Mapped[bool | None] = mapped_column(Boolean)
    mtu: Mapped[int | None] = mapped_column(Integer)
    speed_mbps: Mapped[int | None] = mapped_column(Integer)


class ServerRoute(Base):
    __tablename__ = "server_routes"
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    destination: Mapped[str] = mapped_column(String(64))
    gateway: Mapped[str | None] = mapped_column(String(64))
    interface: Mapped[str | None] = mapped_column(String(255))
    metric: Mapped[int | None] = mapped_column(Integer)


class ServerPort(Base):
    __tablename__ = "server_ports"
    __table_args__ = (Index("ix_server_ports_server_port", "server_id", "port"),)
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    protocol: Mapped[str] = mapped_column(String(8))  # tcp|udp
    address: Mapped[str] = mapped_column(String(64))
    port: Mapped[int] = mapped_column(Integer)
    pid: Mapped[int | None] = mapped_column(Integer)
    process_name: Mapped[str | None] = mapped_column(String(255))


class ServerConnection(Base):
    __tablename__ = "server_connections"
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    protocol: Mapped[str] = mapped_column(String(8))
    local_address: Mapped[str | None] = mapped_column(String(64))
    local_port: Mapped[int | None] = mapped_column(Integer)
    remote_address: Mapped[str | None] = mapped_column(String(64), index=True)
    remote_port: Mapped[int | None] = mapped_column(Integer)
    state: Mapped[str | None] = mapped_column(String(32))
    pid: Mapped[int | None] = mapped_column(Integer)
    process_name: Mapped[str | None] = mapped_column(String(255))


class ServerProcess(Base):
    __tablename__ = "server_processes"
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    pid: Mapped[int] = mapped_column(Integer)
    ppid: Mapped[int | None] = mapped_column(Integer)
    name: Mapped[str | None] = mapped_column(String(255), index=True)
    username: Mapped[str | None] = mapped_column(String(255))
    exe: Mapped[str | None] = mapped_column(Text)
    cmdline: Mapped[str | None] = mapped_column(Text)  # secrets masked by agent and server
    started_at: Mapped[datetime | None] = mapped_column(DateTime)
    memory_mb: Mapped[float | None] = mapped_column(Float)


class ServerService(Base):
    __tablename__ = "server_services"
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    name: Mapped[str] = mapped_column(String(255), index=True)
    display_name: Mapped[str | None] = mapped_column(String(512))
    status: Mapped[str | None] = mapped_column(String(32))
    start_type: Mapped[str | None] = mapped_column(String(32))
    run_as: Mapped[str | None] = mapped_column(String(255))
    exe_path: Mapped[str | None] = mapped_column(Text)


class ServerPackage(Base):
    """OS packages (kind=package) and installed software (kind=software)."""

    __tablename__ = "server_packages"
    __table_args__ = (Index("ix_server_packages_server_name", "server_id", "name"),)
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    kind: Mapped[str] = mapped_column(String(16), index=True)  # package|software
    name: Mapped[str] = mapped_column(String(255), index=True)
    version: Mapped[str | None] = mapped_column(String(255))
    arch: Mapped[str | None] = mapped_column(String(32))
    vendor: Mapped[str | None] = mapped_column(String(255))
    source: Mapped[str | None] = mapped_column(String(32))  # rpm|dpkg|registry|msi|hotfix
    install_date: Mapped[str | None] = mapped_column(String(32))
    install_location: Mapped[str | None] = mapped_column(Text)


class ServerAccount(Base):
    __tablename__ = "server_accounts"
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    kind: Mapped[str] = mapped_column(String(8))  # user|group
    name: Mapped[str] = mapped_column(String(255))
    account_id: Mapped[str | None] = mapped_column(String(128))  # uid / gid / SID
    primary_group: Mapped[str | None] = mapped_column(String(128))
    home: Mapped[str | None] = mapped_column(String(512))
    shell: Mapped[str | None] = mapped_column(String(255))
    is_admin: Mapped[bool | None] = mapped_column(Boolean)
    disabled: Mapped[bool | None] = mapped_column(Boolean)
    members: Mapped[list | None] = mapped_column(JSON)
    description: Mapped[str | None] = mapped_column(Text)


class MiddlewareInstance(Base):
    __tablename__ = "middleware_instances"
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    instance_key: Mapped[str] = mapped_column(String(512))
    product: Mapped[str] = mapped_column(String(64), index=True)  # canonical key, e.g. tomcat
    display_name: Mapped[str | None] = mapped_column(String(128))
    vendor: Mapped[str | None] = mapped_column(String(128))
    version: Mapped[str | None] = mapped_column(String(128))
    version_source: Mapped[str | None] = mapped_column(String(64))
    edition: Mapped[str | None] = mapped_column(String(128))
    install_path: Mapped[str | None] = mapped_column(Text)
    exe_path: Mapped[str | None] = mapped_column(Text)
    install_source: Mapped[str | None] = mapped_column(String(32))  # os_package|binary|unknown
    status: Mapped[str | None] = mapped_column(String(32))  # running|stopped|installed
    pid: Mapped[int | None] = mapped_column(Integer)
    run_user: Mapped[str | None] = mapped_column(String(255))
    service_name: Mapped[str | None] = mapped_column(String(255))
    ports: Mapped[list | None] = mapped_column(JSON)
    config_path: Mapped[str | None] = mapped_column(Text)
    config_summary: Mapped[dict | None] = mapped_column(JSON)
    references: Mapped[list | None] = mapped_column("refs", JSON)  # config-derived upstream targets
    install_date: Mapped[str | None] = mapped_column(String(32))
    detection_methods: Mapped[list | None] = mapped_column(JSON)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class DatabaseInstance(Base):
    __tablename__ = "database_instances"
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    instance_key: Mapped[str] = mapped_column(String(512))
    product: Mapped[str] = mapped_column(String(64), index=True)
    display_name: Mapped[str | None] = mapped_column(String(128))
    vendor: Mapped[str | None] = mapped_column(String(128))
    version: Mapped[str | None] = mapped_column(String(128))
    version_source: Mapped[str | None] = mapped_column(String(64))
    edition: Mapped[str | None] = mapped_column(String(128))
    instance_name: Mapped[str | None] = mapped_column(String(128))
    sid: Mapped[str | None] = mapped_column(String(128))
    port: Mapped[int | None] = mapped_column(Integer)
    ports: Mapped[list | None] = mapped_column(JSON)
    status: Mapped[str | None] = mapped_column(String(32))
    pid: Mapped[int | None] = mapped_column(Integer)
    run_user: Mapped[str | None] = mapped_column(String(255))
    install_path: Mapped[str | None] = mapped_column(Text)
    exe_path: Mapped[str | None] = mapped_column(Text)
    install_source: Mapped[str | None] = mapped_column(String(32))
    config_path: Mapped[str | None] = mapped_column(Text)
    data_path: Mapped[str | None] = mapped_column(Text)
    listener_info: Mapped[dict | None] = mapped_column(JSON)
    service_name: Mapped[str | None] = mapped_column(String(255))
    patch_info: Mapped[str | None] = mapped_column(Text)
    detection_methods: Mapped[list | None] = mapped_column(JSON)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


# --------------------------------------------------------------------------
# Collection history / change history
# --------------------------------------------------------------------------
class CollectionRun(Base):
    __tablename__ = "collection_runs"
    id: Mapped[int] = _pk()
    agent_id: Mapped[int | None] = mapped_column(ForeignKey("agents.id", ondelete="SET NULL"), index=True)
    server_id: Mapped[int | None] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    collected_at: Mapped[datetime | None] = mapped_column(DateTime)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16))  # success|partial|failed
    payload_sha256: Mapped[str | None] = mapped_column(String(64))
    payload_bytes: Mapped[int | None] = mapped_column(Integer)
    integrity_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    agent_version: Mapped[str | None] = mapped_column(String(32))
    section_counts: Mapped[dict | None] = mapped_column(JSON)
    errors: Mapped[list | None] = mapped_column(JSON)
    changes_count: Mapped[int] = mapped_column(Integer, default=0)
    is_baseline: Mapped[bool] = mapped_column(Boolean, default=False)
    data_source: Mapped[str] = mapped_column(String(16), default="agent")


class CollectionSnapshot(Base):
    __tablename__ = "collection_snapshots"
    id: Mapped[int] = _pk()
    run_id: Mapped[int] = mapped_column(ForeignKey("collection_runs.id", ondelete="CASCADE"), unique=True)
    server_id: Mapped[int] = _server_fk()
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    payload_gz: Mapped[bytes] = mapped_column(LargeBinary)


class AssetChange(Base):
    __tablename__ = "asset_changes"
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    run_id: Mapped[int | None] = mapped_column(ForeignKey("collection_runs.id", ondelete="SET NULL"), index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    category: Mapped[str] = mapped_column(String(32), index=True)
    change_type: Mapped[str] = mapped_column(String(16))  # added|removed|modified
    item: Mapped[str] = mapped_column(String(512))
    field: Mapped[str | None] = mapped_column(String(64))
    old_value: Mapped[str | None] = mapped_column(Text)
    new_value: Mapped[str | None] = mapped_column(Text)


class DiscoveredHost(Base):
    """Hosts seen on the network / cloud API that have no agent (unregistered assets)."""

    __tablename__ = "discovered_hosts"
    id: Mapped[int] = _pk()
    ip: Mapped[str] = mapped_column(String(64), unique=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    environment_id: Mapped[int | None] = mapped_column(ForeignKey("environments.id", ondelete="SET NULL"))
    subnet_id: Mapped[int | None] = mapped_column(ForeignKey("subnets.id", ondelete="SET NULL"))
    source: Mapped[str] = mapped_column(String(32))  # connection_peer|cloud_api
    evidence: Mapped[dict | None] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), default="unmanaged")  # unmanaged|ignored
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    data_source: Mapped[str] = mapped_column(String(16), default="agent")


# --------------------------------------------------------------------------
# Topology
# --------------------------------------------------------------------------
class TopologyLink(Base):
    """Directed connection client(source) -> service(target).

    confidence = ``confirmed`` when an agent observed the live socket,
    ``inferred`` when only derived from configuration files.
    """

    __tablename__ = "topology_links"
    id: Mapped[int] = _pk()
    link_key: Mapped[str] = mapped_column(String(255), unique=True)
    source_server_id: Mapped[int | None] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64))
    target_server_id: Mapped[int | None] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), index=True)
    target_ip: Mapped[str | None] = mapped_column(String(64))
    target_host: Mapped[str | None] = mapped_column(String(255))
    target_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(8), default="tcp")
    confidence: Mapped[str] = mapped_column(String(16), index=True)  # confirmed|inferred
    evidence_type: Mapped[str] = mapped_column(String(16))  # socket|config
    evidence: Mapped[str | None] = mapped_column(Text)
    source_component: Mapped[str | None] = mapped_column(String(128))
    target_component: Mapped[str | None] = mapped_column(String(128))
    observer_server_id: Mapped[int | None] = mapped_column(Integer)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    data_source: Mapped[str] = mapped_column(String(16), default="agent")


# --------------------------------------------------------------------------
# Vulnerability intelligence
# --------------------------------------------------------------------------
class ProductCatalog(Base):
    """Maps inventory product keys to CPE identifiers and EOL feeds."""

    __tablename__ = "product_catalog"
    id: Mapped[int] = _pk()
    kind: Mapped[str] = mapped_column(String(16))  # os|middleware|database|package
    product_key: Mapped[str] = mapped_column(String(64), unique=True)
    display_name: Mapped[str] = mapped_column(String(128))
    aliases: Mapped[list | None] = mapped_column(JSON)
    cpe_part: Mapped[str | None] = mapped_column(String(1))
    cpe_vendor: Mapped[str | None] = mapped_column(String(128))
    cpe_product: Mapped[str | None] = mapped_column(String(128))
    cpe_alt: Mapped[list | None] = mapped_column(JSON)  # additional [vendor, product] pairs
    cpe_version_tag: Mapped[str | None] = mapped_column(String(32))  # e.g. r2
    eol_slug: Mapped[str | None] = mapped_column(String(64))
    nvd_sync: Mapped[bool] = mapped_column(Boolean, default=True)
    note: Mapped[str | None] = mapped_column(Text)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_sync_total: Mapped[int | None] = mapped_column(Integer)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id: Mapped[int] = _pk()
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    title: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text)
    cvss_version: Mapped[str | None] = mapped_column(String(8))
    cvss_score: Mapped[float | None] = mapped_column(Float, index=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(16), default="None", index=True)
    attack_vector: Mapped[str | None] = mapped_column(String(32))
    attack_complexity: Mapped[str | None] = mapped_column(String(32))
    privileges_required: Mapped[str | None] = mapped_column(String(32))
    user_interaction: Mapped[str | None] = mapped_column(String(32))
    cwe_ids: Mapped[list | None] = mapped_column(JSON)
    references: Mapped[list | None] = mapped_column("refs", JSON)
    published_at: Mapped[datetime | None] = mapped_column(DateTime)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime)
    vuln_status: Mapped[str | None] = mapped_column(String(32))
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    source: Mapped[str] = mapped_column(String(16), default="nvd")  # nvd|manual|sample
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    affects: Mapped[list[VulnerabilityAffect]] = relationship(
        back_populates="vulnerability", cascade="all, delete-orphan"
    )


class VulnerabilityAffect(Base):
    __tablename__ = "vulnerability_affects"
    __table_args__ = (Index("ix_affect_vendor_product", "cpe_vendor", "cpe_product"),)
    id: Mapped[int] = _pk()
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True)
    cpe_part: Mapped[str | None] = mapped_column(String(1))
    cpe_vendor: Mapped[str] = mapped_column(String(128))
    cpe_product: Mapped[str] = mapped_column(String(128))
    version_exact: Mapped[str | None] = mapped_column(String(128))
    version_update: Mapped[str | None] = mapped_column(String(64))
    version_start_incl: Mapped[str | None] = mapped_column(String(128))
    version_start_excl: Mapped[str | None] = mapped_column(String(128))
    version_end_incl: Mapped[str | None] = mapped_column(String(128))
    version_end_excl: Mapped[str | None] = mapped_column(String(128))
    criteria: Mapped[str | None] = mapped_column(String(512))
    conditional: Mapped[bool] = mapped_column(Boolean, default=False)  # needs another platform/config
    condition_note: Mapped[str | None] = mapped_column(Text)

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="affects")


class KevEntry(Base):
    __tablename__ = "kev_entries"
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor: Mapped[str | None] = mapped_column(String(255))
    product: Mapped[str | None] = mapped_column(String(255))
    name: Mapped[str | None] = mapped_column(Text)
    date_added: Mapped[str | None] = mapped_column(String(16))
    due_date: Mapped[str | None] = mapped_column(String(16))
    required_action: Mapped[str | None] = mapped_column(Text)
    ransomware_use: Mapped[str | None] = mapped_column(String(32))
    notes: Mapped[str | None] = mapped_column(Text)


class Advisory(Base):
    """Security notices (KISA 보호나라, vendor advisories, manual uploads)."""

    __tablename__ = "advisories"
    __table_args__ = (UniqueConstraint("source", "advisory_id", name="uq_advisory_source_id"),)
    id: Mapped[int] = _pk()
    source: Mapped[str] = mapped_column(String(32), index=True)  # kisa|vendor|manual
    advisory_id: Mapped[str] = mapped_column(String(128))
    title: Mapped[str] = mapped_column(Text)
    url: Mapped[str | None] = mapped_column(Text)
    published_at: Mapped[datetime | None] = mapped_column(DateTime, index=True)
    summary: Mapped[str | None] = mapped_column(Text)
    cve_ids: Mapped[list | None] = mapped_column(JSON)
    detail_fetched: Mapped[bool] = mapped_column(Boolean, default=False)
    keyword_products: Mapped[list | None] = mapped_column(JSON)  # keyword-only relation (not a finding)
    affected_server_count: Mapped[int] = mapped_column(Integer, default=0)  # via CVE-matched findings
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AssetFinding(Base):
    __tablename__ = "asset_findings"
    __table_args__ = (
        UniqueConstraint("server_id", "vulnerability_id", "component_key", name="uq_finding"),
    )
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True)
    component_type: Mapped[str] = mapped_column(String(16))  # os|middleware|database|package
    component_key: Mapped[str] = mapped_column(String(255))
    component_name: Mapped[str | None] = mapped_column(String(255))
    component_version: Mapped[str | None] = mapped_column(String(255))
    match_status: Mapped[str] = mapped_column(String(16), index=True)  # confirmed|needs_review
    match_reason: Mapped[str | None] = mapped_column(Text)
    affected_range: Mapped[str | None] = mapped_column(String(255))
    fixed_version: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(24), default="open", index=True)
    # open|in_progress|resolved|accepted_risk|false_positive
    assignee: Mapped[str | None] = mapped_column(String(128))
    due_date: Mapped[str | None] = mapped_column(String(16))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime)
    note: Mapped[str | None] = mapped_column(Text)
    is_present: Mapped[bool] = mapped_column(Boolean, default=True)
    first_detected_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_detected_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    data_source: Mapped[str] = mapped_column(String(16), default="agent")


class FindingHistory(Base):
    __tablename__ = "finding_history"
    id: Mapped[int] = _pk()
    finding_id: Mapped[int] = mapped_column(ForeignKey("asset_findings.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    actor: Mapped[str | None] = mapped_column(String(64))
    from_status: Mapped[str | None] = mapped_column(String(24))
    to_status: Mapped[str | None] = mapped_column(String(24))
    assignee: Mapped[str | None] = mapped_column(String(128))
    note: Mapped[str | None] = mapped_column(Text)


class EolCycle(Base):
    __tablename__ = "eol_cycles"
    __table_args__ = (UniqueConstraint("slug", "cycle", name="uq_eol_slug_cycle"),)
    id: Mapped[int] = _pk()
    slug: Mapped[str] = mapped_column(String(64), index=True)
    cycle: Mapped[str] = mapped_column(String(64))
    release_date: Mapped[str | None] = mapped_column(String(16))
    eol: Mapped[str | None] = mapped_column(String(16))  # ISO date | "true" | "false"
    support: Mapped[str | None] = mapped_column(String(16))
    extended_support: Mapped[str | None] = mapped_column(String(16))
    latest: Mapped[str | None] = mapped_column(String(64))
    lts: Mapped[str | None] = mapped_column(String(16))
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class EolFinding(Base):
    __tablename__ = "eol_findings"
    __table_args__ = (UniqueConstraint("server_id", "component_key", name="uq_eol_finding"),)
    id: Mapped[int] = _pk()
    server_id: Mapped[int] = _server_fk()
    component_type: Mapped[str] = mapped_column(String(16))
    component_key: Mapped[str] = mapped_column(String(255))
    product: Mapped[str] = mapped_column(String(128))
    version: Mapped[str | None] = mapped_column(String(255))
    slug: Mapped[str | None] = mapped_column(String(64))
    cycle: Mapped[str | None] = mapped_column(String(64))
    eol_date: Mapped[str | None] = mapped_column(String(16))
    latest: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), index=True)  # eol|eol_soon|supported|unknown
    evaluated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    data_source: Mapped[str] = mapped_column(String(16), default="agent")


class SyncRun(Base):
    __tablename__ = "sync_runs"
    id: Mapped[int] = _pk()
    source: Mapped[str] = mapped_column(String(32), index=True)  # nvd|kev|kisa|eol|match|cloud|upload
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime)
    status: Mapped[str] = mapped_column(String(16), default="running")  # running|success|failed|partial
    items_fetched: Mapped[int] = mapped_column(Integer, default=0)
    items_changed: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str | None] = mapped_column(Text)
    triggered_by: Mapped[str | None] = mapped_column(String(64))


# --------------------------------------------------------------------------
# Cloud API integration
# --------------------------------------------------------------------------
class CloudAccount(Base):
    __tablename__ = "cloud_accounts"
    id: Mapped[int] = _pk()
    name: Mapped[str] = mapped_column(String(128), unique=True)
    provider: Mapped[str] = mapped_column(String(32))  # aws
    auth_mode: Mapped[str] = mapped_column(String(16), default="default")  # default|profile
    profile_name: Mapped[str | None] = mapped_column(String(128))
    regions: Mapped[list | None] = mapped_column(JSON)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_status: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class CloudResource(Base):
    __tablename__ = "cloud_resources"
    __table_args__ = (UniqueConstraint("account_id", "resource_type", "resource_id", name="uq_cloud_res"),)
    id: Mapped[int] = _pk()
    account_id: Mapped[int] = mapped_column(ForeignKey("cloud_accounts.id", ondelete="CASCADE"), index=True)
    resource_type: Mapped[str] = mapped_column(String(32), index=True)
    resource_id: Mapped[str] = mapped_column(String(255))
    name: Mapped[str | None] = mapped_column(String(255))
    region: Mapped[str | None] = mapped_column(String(64))
    vpc_id: Mapped[str | None] = mapped_column(String(128))
    environment_id: Mapped[int | None] = mapped_column(ForeignKey("environments.id", ondelete="SET NULL"))
    summary: Mapped[str | None] = mapped_column(Text)
    data: Mapped[dict | None] = mapped_column(JSON)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
