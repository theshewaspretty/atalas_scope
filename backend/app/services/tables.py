"""Table registry: one engine for every inventory / vulnerability list.

Each table is a declarative column list + join description. The engine adds
search, filters, sort, pagination and Excel export, so a new list needs no new
endpoint or frontend page.

Query parameters
----------------
q=<text>                  free-text search over searchable columns
f_<col>=a,b               filter (select columns: IN, text columns: contains)
f_<col>__gte|lte|gt|lt=   range filter (number / datetime)
f_<col>__days=N           datetime within the last N days
f_<col>__ne=value         not equal
f_<col>__null=true|false  null check
sort=<col>&order=asc|desc
page=1&page_size=50
"""
from __future__ import annotations

import io
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from sqlalchemy import String, and_, case, cast, func, or_, select
from sqlalchemy.orm import Session, aliased
from sqlalchemy.sql import Select

from ..models import (
    Advisory,
    Agent,
    AssetChange,
    AssetFinding,
    AuditLog,
    CloudAccount,
    CloudResource,
    CollectionRun,
    DatabaseInstance,
    DiscoveredHost,
    Environment,
    EolFinding,
    MiddlewareInstance,
    Server,
    ServerAccount,
    ServerConnection,
    ServerDisk,
    ServerFilesystem,
    ServerInterface,
    ServerPackage,
    ServerPort,
    ServerProcess,
    ServerRoute,
    ServerService,
    Subnet,
    SyncRun,
    TopologyLink,
    User,
    Vulnerability,
    utcnow,
)

MAX_PAGE_SIZE = 500
MAX_EXPORT_ROWS = 200_000
S, E, SN, V, F = Server, Environment, Subnet, Vulnerability, AssetFinding


@dataclass
class Col:
    key: str
    label: str
    expr: Any
    type: str = "text"  # text|number|datetime|bool|severity|badge|list|json|duration|mb|gb|pct|url
    search: bool = False
    filter: str | None = None  # select|text
    hidden: bool = False
    link: str | None = None  # server|cve
    sort_key: str | None = None
    export: bool = True


@dataclass
class TableDef:
    id: str
    title: str
    cols: list[Col]
    build: Callable[[Select], Select]
    default_sort: tuple[str, str] = ("hostname", "asc")
    min_role: str = "viewer"
    description: str = ""
    by_key: dict[str, Col] = field(default_factory=dict)

    def __post_init__(self):
        self.by_key = {c.key: c for c in self.cols}


class TableError(ValueError):
    pass


# --------------------------------------------------------------------------
# reusable expressions
# --------------------------------------------------------------------------
def _agent_health():
    return func.coalesce(
        select(Agent.health)
        .where(Agent.server_id == S.id, Agent.status == "active")
        .order_by(Agent.last_seen_at.desc())
        .limit(1)
        .correlate(S)
        .scalar_subquery(),
        "none",
    )


_OPEN = ("open", "in_progress")


def _open_findings(*extra):
    return func.coalesce(
        select(func.count())
        .select_from(F)
        .join(V, V.id == F.vulnerability_id)
        .where(F.server_id == S.id, F.is_present.is_(True), F.status.in_(_OPEN), *extra)
        .correlate(S)
        .scalar_subquery(),
        0,
    )


def _count_of(model, *extra):
    return (
        select(func.count()).select_from(model).where(model.server_id == S.id, *extra).correlate(S).scalar_subquery()
    )


def _os_eol():
    return (
        select(EolFinding.status)
        .where(EolFinding.server_id == S.id, EolFinding.component_key == "os")
        .limit(1)
        .correlate(S)
        .scalar_subquery()
    )


SEVERITY_RANK = case(
    (V.severity == "Critical", 4), (V.severity == "High", 3), (V.severity == "Medium", 2), (V.severity == "Low", 1),
    else_=0,
)


def _srv(search: bool = True) -> list[Col]:
    """Common leading columns for per-server tables."""
    return [
        Col("server_id", "서버 ID", S.id, "number", hidden=True, export=False),
        Col("hostname", "호스트명", S.hostname, search=search, link="server"),
        Col("environment", "환경", E.name, filter="select"),
        Col("env_type", "구분", E.env_type, "badge", filter="select", hidden=True),
        Col("primary_ip", "IP", S.primary_ip, search=search),
        Col("os_family", "OS 계열", S.os_family, "badge", filter="select", hidden=True),
    ]


def _src(expr=None) -> Col:
    return Col("data_source", "데이터 출처", S.data_source if expr is None else expr, "badge", filter="select")


def _child(model) -> Callable[[Select], Select]:
    def build(stmt: Select) -> Select:
        return (
            stmt.select_from(model)
            .join(S, S.id == model.server_id)
            .outerjoin(E, E.id == S.environment_id)
            .where(S.is_active.is_(True))
        )

    return build


def _servers_build(stmt: Select) -> Select:
    return (
        stmt.select_from(S)
        .outerjoin(E, E.id == S.environment_id)
        .outerjoin(SN, SN.id == S.subnet_id)
        .where(S.is_active.is_(True))
    )


TABLES: dict[str, TableDef] = {}


def _reg(td: TableDef) -> None:
    TABLES[td.id] = td


# --------------------------------------------------------------------------
# asset tables
# --------------------------------------------------------------------------
_reg(TableDef(
    "servers", "전체 서버",
    [
        Col("server_id", "서버 ID", S.id, "number", hidden=True, export=False),
        Col("hostname", "호스트명", S.hostname, search=True, link="server"),
        Col("fqdn", "FQDN", S.fqdn, search=True, hidden=True),
        Col("environment", "환경", E.name, filter="select"),
        Col("env_type", "구분", E.env_type, "badge", filter="select"),
        Col("subnet", "서브넷", SN.cidr, filter="text"),
        Col("primary_ip", "IP", S.primary_ip, search=True),
        Col("os_family", "OS 계열", S.os_family, "badge", filter="select"),
        Col("os_name", "OS", S.os_name, search=True),
        Col("os_version", "OS 버전", S.os_version),
        Col("cpu_logical", "CPU(논리)", S.cpu_logical, "number"),
        Col("memory_total_mb", "메모리", S.memory_total_mb, "mb"),
        Col("disk_total_gb", "디스크", S.disk_total_gb, "gb"),
        Col("middleware_count", "미들웨어", _count_of(MiddlewareInstance), "number"),
        Col("database_count", "DB", _count_of(DatabaseInstance), "number"),
        Col("agent_health", "Agent", _agent_health(), "badge", filter="select"),
        Col("vuln_critical", "Critical", _open_findings(V.severity == "Critical", F.match_status == "confirmed"), "number"),
        Col("vuln_high", "High", _open_findings(V.severity == "High", F.match_status == "confirmed"), "number"),
        Col("vuln_open", "미조치 취약점", _open_findings(), "number"),
        Col("first_seen_at", "최초 등록", S.first_seen_at, "datetime"),
        Col("last_collected_at", "최근 수집", S.last_collected_at, "datetime"),
        _src(),
    ],
    _servers_build,
    description="Agent/클라우드 API로 수집된 전체 서버 자산",
))

_reg(TableDef(
    "os_details", "OS 상세",
    _srv() + [
        Col("os_name", "OS", S.os_name, search=True),
        Col("os_distribution", "배포판", S.os_distribution, filter="select"),
        Col("os_version", "버전", S.os_version),
        Col("os_build", "빌드", S.os_build),
        Col("kernel_version", "커널", S.kernel_version, search=True),
        Col("architecture", "아키텍처", S.architecture, filter="select"),
        Col("timezone", "시간대", S.timezone),
        Col("boot_time", "부팅 시각", S.boot_time, "datetime"),
        Col("uptime_seconds", "Uptime", S.uptime_seconds, "duration"),
        Col("firewall_status", "방화벽", S.firewall_status, "badge", filter="select"),
        Col("eol_status", "OS 지원 상태", _os_eol(), "badge", filter="select"),
        Col("last_collected_at", "최근 수집", S.last_collected_at, "datetime"),
        _src(),
    ],
    _servers_build,
))
TABLES["os_details"].by_key["os_family"].hidden = False

_reg(TableDef(
    "hardware", "하드웨어",
    _srv() + [
        Col("manufacturer", "제조사", S.manufacturer, filter="select", search=True),
        Col("model", "모델", S.model, search=True),
        Col("serial_number", "시리얼", S.serial_number, search=True),
        Col("virtualization", "가상화", S.virtualization, filter="select"),
        Col("cpu_model", "CPU", S.cpu_model, search=True),
        Col("cpu_sockets", "소켓", S.cpu_sockets, "number"),
        Col("cpu_cores", "코어", S.cpu_cores, "number"),
        Col("cpu_logical", "논리 CPU", S.cpu_logical, "number"),
        Col("memory_total_mb", "메모리", S.memory_total_mb, "mb"),
        Col("swap_total_mb", "Swap", S.swap_total_mb, "mb"),
        Col("disk_total_gb", "디스크 합계", S.disk_total_gb, "gb"),
        _src(),
    ],
    _servers_build,
))

_reg(TableDef(
    "disks", "디스크",
    _srv() + [
        Col("device", "디바이스", ServerDisk.device, search=True),
        Col("model", "모델", ServerDisk.model, search=True),
        Col("serial", "시리얼", ServerDisk.serial),
        Col("media_type", "유형", ServerDisk.media_type, "badge", filter="select"),
        Col("size_gb", "용량", ServerDisk.size_gb, "gb"),
        _src(),
    ],
    _child(ServerDisk),
))

_reg(TableDef(
    "filesystems", "파일시스템",
    _srv() + [
        Col("mountpoint", "마운트", ServerFilesystem.mountpoint, search=True),
        Col("device", "디바이스", ServerFilesystem.device, search=True),
        Col("fstype", "FS 유형", ServerFilesystem.fstype, "badge", filter="select"),
        Col("total_gb", "전체", ServerFilesystem.total_gb, "gb"),
        Col("used_gb", "사용", ServerFilesystem.used_gb, "gb"),
        Col("use_pct", "사용률", ServerFilesystem.use_pct, "pct"),
        _src(),
    ],
    _child(ServerFilesystem),
))

_reg(TableDef(
    "interfaces", "네트워크 인터페이스",
    _srv(search=False) + [
        Col("name", "인터페이스", ServerInterface.name, search=True),
        Col("address", "IP 주소", ServerInterface.address, search=True),
        Col("family", "유형", ServerInterface.family, "badge", filter="select"),
        Col("prefix", "Prefix", ServerInterface.prefix, "number"),
        Col("netmask", "넷마스크", ServerInterface.netmask),
        Col("network_cidr", "서브넷", ServerInterface.network_cidr, filter="text"),
        Col("mac", "MAC", ServerInterface.mac, search=True),
        Col("is_up", "Up", ServerInterface.is_up, "bool", filter="select"),
        Col("mtu", "MTU", ServerInterface.mtu, "number"),
        Col("speed_mbps", "속도(Mbps)", ServerInterface.speed_mbps, "number"),
        Col("default_gateway", "기본 게이트웨이", S.default_gateway),
        Col("dns_servers", "DNS", S.dns_servers, "list"),
        _src(),
    ],
    _child(ServerInterface),
))
TABLES["interfaces"].by_key["hostname"].search = True

_reg(TableDef(
    "routes", "라우팅",
    _srv() + [
        Col("destination", "목적지", ServerRoute.destination, search=True),
        Col("gateway", "게이트웨이", ServerRoute.gateway, search=True),
        Col("interface", "인터페이스", ServerRoute.interface),
        Col("metric", "Metric", ServerRoute.metric, "number"),
        _src(),
    ],
    _child(ServerRoute),
))

_reg(TableDef(
    "ports", "Listening 포트",
    _srv() + [
        Col("protocol", "프로토콜", ServerPort.protocol, "badge", filter="select"),
        Col("port", "포트", ServerPort.port, "number", search=True, filter="text"),
        Col("address", "바인드 주소", ServerPort.address, search=True),
        Col("process_name", "프로세스", ServerPort.process_name, search=True, filter="text"),
        Col("pid", "PID", ServerPort.pid, "number"),
        _src(),
    ],
    _child(ServerPort),
    default_sort=("port", "asc"),
))

_reg(TableDef(
    "connections", "네트워크 연결",
    _srv() + [
        Col("protocol", "프로토콜", ServerConnection.protocol, "badge", filter="select"),
        Col("local_address", "로컬 주소", ServerConnection.local_address),
        Col("local_port", "로컬 포트", ServerConnection.local_port, "number"),
        Col("remote_address", "원격 주소", ServerConnection.remote_address, search=True),
        Col("remote_port", "원격 포트", ServerConnection.remote_port, "number", filter="text"),
        Col("state", "상태", ServerConnection.state, "badge", filter="select"),
        Col("process_name", "프로세스", ServerConnection.process_name, search=True),
        Col("pid", "PID", ServerConnection.pid, "number"),
        _src(),
    ],
    _child(ServerConnection),
    description="수집 시점에 관측된 소켓 스냅샷",
))

_reg(TableDef(
    "processes", "프로세스",
    _srv() + [
        Col("name", "프로세스", ServerProcess.name, search=True),
        Col("pid", "PID", ServerProcess.pid, "number"),
        Col("ppid", "PPID", ServerProcess.ppid, "number", hidden=True),
        Col("username", "실행 계정", ServerProcess.username, search=True, filter="text"),
        Col("memory_mb", "메모리", ServerProcess.memory_mb, "mb"),
        Col("started_at", "시작 시각", ServerProcess.started_at, "datetime"),
        Col("exe", "실행 파일", ServerProcess.exe, search=True),
        Col("cmdline", "명령줄(마스킹)", ServerProcess.cmdline, search=True),
        _src(),
    ],
    _child(ServerProcess),
    description="수집 시점의 프로세스 스냅샷. 명령줄의 비밀번호/토큰은 마스킹됩니다.",
))

_reg(TableDef(
    "services", "서비스",
    _srv() + [
        Col("name", "서비스", ServerService.name, search=True),
        Col("display_name", "표시 이름", ServerService.display_name, search=True),
        Col("status", "상태", ServerService.status, "badge", filter="select"),
        Col("start_type", "시작 유형", ServerService.start_type, "badge", filter="select"),
        Col("run_as", "실행 계정", ServerService.run_as, filter="text"),
        Col("exe_path", "실행 경로", ServerService.exe_path, search=True),
        _src(),
    ],
    _child(ServerService),
))


def _pkg_table(table_id: str, title: str, kind: str, desc: str) -> None:
    def build(stmt: Select) -> Select:
        return _child(ServerPackage)(stmt).where(ServerPackage.kind == kind)

    _reg(TableDef(
        table_id, title,
        _srv() + [
            Col("name", "이름", ServerPackage.name, search=True),
            Col("version", "버전", ServerPackage.version, search=True),
            Col("arch", "아키텍처", ServerPackage.arch, filter="select"),
            Col("vendor", "벤더", ServerPackage.vendor, search=True, filter="text"),
            Col("source", "출처", ServerPackage.source, "badge", filter="select"),
            Col("install_date", "설치일", ServerPackage.install_date),
            Col("install_location", "설치 경로", ServerPackage.install_location, hidden=kind == "package"),
            _src(),
        ],
        build, description=desc,
    ))


_pkg_table("packages", "패키지", "package", "OS 패키지 관리자(rpm/dpkg) 및 Windows 업데이트(hotfix)")
_pkg_table("software", "설치 소프트웨어", "software", "설치 프로그램(Windows 레지스트리 등)")

_reg(TableDef(
    "accounts", "로컬 계정/그룹",
    _srv() + [
        Col("kind", "유형", ServerAccount.kind, "badge", filter="select"),
        Col("name", "이름", ServerAccount.name, search=True),
        Col("account_id", "UID/GID/SID", ServerAccount.account_id),
        Col("is_admin", "관리자 권한", ServerAccount.is_admin, "bool", filter="select"),
        Col("disabled", "비활성", ServerAccount.disabled, "bool", filter="select"),
        Col("shell", "셸", ServerAccount.shell),
        Col("home", "홈", ServerAccount.home, hidden=True),
        Col("members", "구성원", ServerAccount.members, "list"),
        Col("description", "설명", ServerAccount.description),
        _src(),
    ],
    _child(ServerAccount),
    description="계정 이름과 속성만 수집합니다(비밀번호 해시 등 인증정보는 수집하지 않음).",
))

_MW, _DB = MiddlewareInstance, DatabaseInstance
_reg(TableDef(
    "middleware", "미들웨어",
    _srv() + [
        Col("instance_id", "ID", _MW.id, "number", hidden=True, export=False),
        Col("product", "제품 키", _MW.product, filter="select", hidden=True),
        Col("display_name", "제품", func.coalesce(_MW.display_name, _MW.product), search=True, filter="select"),
        Col("version", "버전", _MW.version, search=True),
        Col("edition", "에디션", _MW.edition),
        Col("status", "상태", _MW.status, "badge", filter="select"),
        Col("ports", "포트", _MW.ports, "list"),
        Col("pid", "PID", _MW.pid, "number"),
        Col("run_user", "실행 계정", _MW.run_user),
        Col("service_name", "서비스", _MW.service_name),
        Col("install_path", "설치 경로", _MW.install_path, search=True),
        Col("exe_path", "실행 파일", _MW.exe_path, hidden=True),
        Col("config_path", "설정 파일", _MW.config_path),
        Col("config_summary", "주요 설정", _MW.config_summary, "json", hidden=True),
        Col("install_source", "설치 방식", _MW.install_source, "badge", filter="select"),
        Col("install_date", "설치일", _MW.install_date),
        Col("version_source", "버전 근거", _MW.version_source, hidden=True),
        Col("detection_methods", "탐지 근거", _MW.detection_methods, "list"),
        Col("last_seen_at", "최근 확인", _MW.last_seen_at, "datetime"),
        _src(),
    ],
    _child(_MW),
))

_reg(TableDef(
    "databases", "데이터베이스",
    _srv() + [
        Col("instance_id", "ID", _DB.id, "number", hidden=True, export=False),
        Col("product", "제품 키", _DB.product, filter="select", hidden=True),
        Col("display_name", "제품", func.coalesce(_DB.display_name, _DB.product), search=True, filter="select"),
        Col("version", "버전", _DB.version, search=True),
        Col("edition", "에디션", _DB.edition),
        Col("instance_name", "인스턴스", _DB.instance_name, search=True),
        Col("sid", "SID", _DB.sid, search=True),
        Col("port", "포트", _DB.port, "number"),
        Col("status", "상태", _DB.status, "badge", filter="select"),
        Col("run_user", "실행 계정", _DB.run_user),
        Col("service_name", "서비스", _DB.service_name),
        Col("install_path", "설치 경로", _DB.install_path, search=True),
        Col("config_path", "설정 파일", _DB.config_path),
        Col("data_path", "데이터 경로", _DB.data_path, hidden=True),
        Col("listener_info", "리스너", _DB.listener_info, "json"),
        Col("patch_info", "패치 정보", _DB.patch_info),
        Col("install_source", "설치 방식", _DB.install_source, "badge", filter="select"),
        Col("version_source", "버전 근거", _DB.version_source, hidden=True),
        Col("detection_methods", "탐지 근거", _DB.detection_methods, "list"),
        Col("last_seen_at", "최근 확인", _DB.last_seen_at, "datetime"),
        _src(),
    ],
    _child(_DB),
))


# --------------------------------------------------------------------------
# agents / history
# --------------------------------------------------------------------------
def _agents_build(stmt: Select) -> Select:
    return (
        stmt.select_from(Agent)
        .outerjoin(S, S.id == Agent.server_id)
        .outerjoin(E, E.id == func.coalesce(S.environment_id, Agent.environment_id))
    )


_reg(TableDef(
    "agents", "Agent 관리",
    [
        Col("agent_id", "ID", Agent.id, "number", hidden=True, export=False),
        Col("server_id", "서버 ID", Agent.server_id, "number", hidden=True, export=False),
        Col("hostname", "호스트명", func.coalesce(S.hostname, Agent.hostname), search=True, link="server"),
        Col("environment", "환경", E.name, filter="select"),
        Col("agent_uid", "Agent UID", Agent.agent_uid, search=True),
        Col("health", "상태", Agent.health, "badge", filter="select"),
        Col("status", "등록 상태", Agent.status, "badge", filter="select"),
        Col("version", "버전", Agent.version, filter="select"),
        Col("os_family", "OS 계열", Agent.os_family, "badge", filter="select"),
        Col("collect_interval_sec", "수집 주기(초)", Agent.collect_interval_sec, "number"),
        Col("last_seen_at", "최근 통신", Agent.last_seen_at, "datetime"),
        Col("last_collect_at", "최근 수집", Agent.last_collect_at, "datetime"),
        Col("last_ip", "접속 IP", Agent.last_ip, search=True),
        Col("last_error", "최근 오류", Agent.last_error),
        Col("enrolled_at", "등록 시각", Agent.enrolled_at, "datetime"),
        _src(Agent.data_source),
    ],
    _agents_build,
    default_sort=("last_seen_at", "desc"),
))


def _runs_build(stmt: Select) -> Select:
    return (
        stmt.select_from(CollectionRun)
        .outerjoin(S, S.id == CollectionRun.server_id)
        .outerjoin(E, E.id == S.environment_id)
    )


_reg(TableDef(
    "collection_runs", "수집 이력",
    [
        Col("run_id", "수집 ID", CollectionRun.id, "number"),
        Col("server_id", "서버 ID", CollectionRun.server_id, "number", hidden=True, export=False),
        Col("hostname", "호스트명", S.hostname, search=True, link="server"),
        Col("environment", "환경", E.name, filter="select"),
        Col("received_at", "수신 시각", CollectionRun.received_at, "datetime"),
        Col("collected_at", "수집 시각", CollectionRun.collected_at, "datetime", hidden=True),
        Col("status", "결과", CollectionRun.status, "badge", filter="select"),
        Col("duration_ms", "소요(ms)", CollectionRun.duration_ms, "number"),
        Col("payload_bytes", "크기(bytes)", CollectionRun.payload_bytes, "number"),
        Col("integrity_verified", "무결성 검증", CollectionRun.integrity_verified, "bool", filter="select"),
        Col("changes_count", "변경 건수", CollectionRun.changes_count, "number"),
        Col("is_baseline", "최초 수집", CollectionRun.is_baseline, "bool", filter="select"),
        Col("section_counts", "수집 항목 수", CollectionRun.section_counts, "json"),
        Col("errors", "오류", CollectionRun.errors, "json"),
        Col("agent_version", "Agent 버전", CollectionRun.agent_version),
        Col("payload_sha256", "SHA-256", CollectionRun.payload_sha256, hidden=True),
        _src(CollectionRun.data_source),
    ],
    _runs_build,
    default_sort=("received_at", "desc"),
))

_reg(TableDef(
    "asset_changes", "자산 변경 이력",
    _srv() + [
        Col("detected_at", "감지 시각", AssetChange.detected_at, "datetime"),
        Col("category", "분류", AssetChange.category, "badge", filter="select"),
        Col("change_type", "변경 유형", AssetChange.change_type, "badge", filter="select"),
        Col("item", "대상", AssetChange.item, search=True),
        Col("field", "항목", AssetChange.field),
        Col("old_value", "이전 값", AssetChange.old_value, search=True),
        Col("new_value", "변경 값", AssetChange.new_value, search=True),
        Col("run_id", "수집 ID", AssetChange.run_id, "number", hidden=True),
        _src(),
    ],
    _child(AssetChange),
    default_sort=("detected_at", "desc"),
    description="직전 수집과 비교해 감지된 변경(최초 수집은 기준선으로 기록되어 변경으로 집계하지 않음)",
))


def _hosts_build(stmt: Select) -> Select:
    return stmt.select_from(DiscoveredHost).outerjoin(E, E.id == DiscoveredHost.environment_id)


_reg(TableDef(
    "discovered_hosts", "미등록 서버",
    [
        Col("host_id", "ID", DiscoveredHost.id, "number", hidden=True, export=False),
        Col("ip", "IP", DiscoveredHost.ip, search=True),
        Col("hostname", "호스트명", DiscoveredHost.hostname, search=True),
        Col("environment", "환경(관측 기준)", E.name, filter="select"),
        Col("source", "탐지 방법", DiscoveredHost.source, "badge", filter="select"),
        Col("evidence", "근거", DiscoveredHost.evidence, "json"),
        Col("status", "상태", DiscoveredHost.status, "badge", filter="select"),
        Col("first_seen_at", "최초 탐지", DiscoveredHost.first_seen_at, "datetime"),
        Col("last_seen_at", "최근 탐지", DiscoveredHost.last_seen_at, "datetime"),
        _src(DiscoveredHost.data_source),
    ],
    _hosts_build,
    default_sort=("last_seen_at", "desc"),
    description="관리 서버와 통신이 관측되었거나 클라우드 API에 존재하지만 Agent가 없는 사설 IP",
))


_SRC_S, _DST_S = aliased(Server), aliased(Server)


def _links_build(stmt: Select) -> Select:
    return (
        stmt.select_from(TopologyLink)
        .outerjoin(_SRC_S, _SRC_S.id == TopologyLink.source_server_id)
        .outerjoin(_DST_S, _DST_S.id == TopologyLink.target_server_id)
    )


_reg(TableDef(
    "topology_links", "연결 관계",
    [
        Col("link_id", "ID", TopologyLink.id, "number", hidden=True, export=False),
        Col("source", "출발지", func.coalesce(_SRC_S.hostname, TopologyLink.source_ip), search=True),
        Col("target", "목적지", func.coalesce(_DST_S.hostname, TopologyLink.target_ip, TopologyLink.target_host), search=True),
        Col("protocol", "프로토콜", TopologyLink.protocol, "badge"),
        Col("target_port", "포트", TopologyLink.target_port, "number", filter="text"),
        Col("confidence", "신뢰도", TopologyLink.confidence, "badge", filter="select"),
        Col("evidence_type", "근거 유형", TopologyLink.evidence_type, "badge", filter="select"),
        Col("source_component", "출발 컴포넌트", TopologyLink.source_component),
        Col("target_component", "대상 컴포넌트", TopologyLink.target_component, filter="select"),
        Col("evidence", "근거", TopologyLink.evidence, search=True),
        Col("first_seen_at", "최초 관측", TopologyLink.first_seen_at, "datetime"),
        Col("last_seen_at", "최근 관측", TopologyLink.last_seen_at, "datetime"),
        _src(TopologyLink.data_source),
    ],
    _links_build,
    default_sort=("last_seen_at", "desc"),
    description="confirmed=실제 TCP 세션 관측, inferred=설정 파일 기반 추정",
))


# --------------------------------------------------------------------------
# vulnerability tables
# --------------------------------------------------------------------------
def _findings_build(stmt: Select) -> Select:
    return (
        stmt.select_from(F)
        .join(V, V.id == F.vulnerability_id)
        .join(S, S.id == F.server_id)
        .outerjoin(E, E.id == S.environment_id)
        .where(S.is_active.is_(True))
    )


_reg(TableDef(
    "findings", "취약점 진단 결과",
    [
        Col("finding_id", "ID", F.id, "number", hidden=True, export=False),
        Col("server_id", "서버 ID", S.id, "number", hidden=True, export=False),
        Col("cve_id", "CVE ID", V.cve_id, search=True, link="cve"),
        Col("severity", "위험도", V.severity, "severity", filter="select", sort_key="severity_rank"),
        Col("severity_rank", "위험도 순위", SEVERITY_RANK, "number", hidden=True, export=False),
        Col("cvss_score", "CVSS", V.cvss_score, "number"),
        Col("is_kev", "KEV(악용 확인)", V.is_kev, "bool", filter="select"),
        Col("hostname", "서버", S.hostname, search=True, link="server"),
        Col("environment", "환경", E.name, filter="select"),
        Col("env_type", "구분", E.env_type, "badge", filter="select", hidden=True),
        Col("primary_ip", "IP", S.primary_ip, search=True, hidden=True),
        Col("component_type", "대상 유형", F.component_type, "badge", filter="select"),
        Col("component_name", "제품", F.component_name, search=True, filter="select"),
        Col("component_version", "설치 버전", F.component_version),
        Col("match_status", "판정", F.match_status, "badge", filter="select"),
        Col("affected_range", "영향 버전", F.affected_range),
        Col("fixed_version", "조치 버전", F.fixed_version),
        Col("status", "조치 상태", F.status, "badge", filter="select"),
        Col("assignee", "담당자", F.assignee, search=True, filter="text"),
        Col("due_date", "조치 기한", F.due_date),
        Col("resolved_at", "조치 완료일", F.resolved_at, "datetime"),
        Col("title", "제목", V.title, search=True, hidden=True),
        Col("match_reason", "판정 근거", F.match_reason, hidden=True),
        Col("note", "조치 메모", F.note, hidden=True),
        Col("is_present", "현재 탐지", F.is_present, "bool", filter="select", hidden=True),
        Col("first_detected_at", "최초 탐지", F.first_detected_at, "datetime"),
        Col("last_detected_at", "최근 탐지", F.last_detected_at, "datetime", hidden=True),
        _src(F.data_source),
    ],
    _findings_build,
    default_sort=("severity", "desc"),
    description="자산 버전과 NVD 영향 범위를 대조한 결과. needs_review=자동 확정 불가(추가 확인 필요)",
))


def _cve_affected_servers():
    return func.coalesce(
        select(func.count(func.distinct(F.server_id)))
        .where(F.vulnerability_id == V.id, F.is_present.is_(True), F.status.in_(_OPEN))
        .correlate(V)
        .scalar_subquery(),
        0,
    )


_reg(TableDef(
    "cves", "CVE 목록",
    [
        Col("cve_id", "CVE ID", V.cve_id, search=True, link="cve"),
        Col("severity", "위험도", V.severity, "severity", filter="select", sort_key="severity_rank"),
        Col("severity_rank", "위험도 순위", SEVERITY_RANK, "number", hidden=True, export=False),
        Col("cvss_score", "CVSS", V.cvss_score, "number"),
        Col("cvss_version", "CVSS 버전", V.cvss_version, filter="select"),
        Col("cvss_vector", "CVSS 벡터", V.cvss_vector, hidden=True),
        Col("attack_vector", "공격 경로", V.attack_vector, "badge", filter="select"),
        Col("attack_complexity", "공격 복잡도", V.attack_complexity, "badge", hidden=True),
        Col("privileges_required", "필요 권한", V.privileges_required, "badge", hidden=True),
        Col("user_interaction", "사용자 상호작용", V.user_interaction, "badge", hidden=True),
        Col("is_kev", "KEV(악용 확인)", V.is_kev, "bool", filter="select"),
        Col("affected_servers", "영향 서버", _cve_affected_servers(), "number"),
        Col("title", "제목", V.title, search=True),
        Col("description", "설명", V.description, search=True, hidden=True),
        Col("published_at", "공개일", V.published_at, "datetime"),
        Col("modified_at", "수정일", V.modified_at, "datetime"),
        Col("vuln_status", "NVD 상태", V.vuln_status, hidden=True),
        Col("source", "출처", V.source, "badge", filter="select"),
    ],
    lambda stmt: stmt.select_from(V),
    default_sort=("published_at", "desc"),
    description="인벤토리에 존재하는 제품에 대해 NVD에서 동기화한 CVE",
))

_reg(TableDef(
    "advisories", "보안 공지",
    [
        Col("advisory_pk", "ID", Advisory.id, "number", hidden=True, export=False),
        Col("source", "출처", Advisory.source, "badge", filter="select"),
        Col("advisory_id", "공지 번호", Advisory.advisory_id, search=True),
        Col("title", "제목", Advisory.title, search=True),
        Col("published_at", "게시일", Advisory.published_at, "datetime"),
        Col("cve_ids", "관련 CVE", Advisory.cve_ids, "list"),
        Col("affected_server_count", "영향 서버(CVE 매칭)", Advisory.affected_server_count, "number"),
        Col("keyword_products", "보유 제품 키워드(참고)", Advisory.keyword_products, "list"),
        Col("detail_fetched", "상세 분석", Advisory.detail_fetched, "bool", filter="select"),
        Col("url", "원문", Advisory.url, "url"),
    ],
    lambda stmt: stmt.select_from(Advisory),
    default_sort=("published_at", "desc"),
    description="KISA 보호나라 보안공지 등. '영향 서버'는 공지의 CVE가 자산에 매칭된 경우만 집계하며, 키워드는 참고용입니다.",
))


def _sum_if(cond):
    return func.coalesce(func.sum(case((cond, 1), else_=0)), 0)


def _vuln_assets_build(stmt: Select) -> Select:
    return (
        stmt.select_from(F)
        .join(V, V.id == F.vulnerability_id)
        .join(S, S.id == F.server_id)
        .outerjoin(E, E.id == S.environment_id)
        .where(S.is_active.is_(True), F.is_present.is_(True), F.status.in_(_OPEN))
        .group_by(S.id, S.hostname, E.name, E.env_type, S.primary_ip, S.os_family, S.os_name, S.data_source)
    )


_CONF = F.match_status == "confirmed"
_reg(TableDef(
    "vulnerable_assets", "취약 자산",
    [
        Col("server_id", "서버 ID", S.id, "number", hidden=True, export=False),
        Col("hostname", "호스트명", S.hostname, search=True, link="server"),
        Col("environment", "환경", E.name, filter="select"),
        Col("env_type", "구분", E.env_type, "badge", filter="select"),
        Col("primary_ip", "IP", S.primary_ip, search=True),
        Col("os_family", "OS 계열", S.os_family, "badge", filter="select"),
        Col("os_name", "OS", S.os_name),
        Col("critical", "Critical", _sum_if(and_(_CONF, V.severity == "Critical")), "number"),
        Col("high", "High", _sum_if(and_(_CONF, V.severity == "High")), "number"),
        Col("medium", "Medium", _sum_if(and_(_CONF, V.severity == "Medium")), "number"),
        Col("low", "Low", _sum_if(and_(_CONF, V.severity == "Low")), "number"),
        Col("needs_review", "추가 확인 필요", _sum_if(F.match_status == "needs_review"), "number"),
        Col("kev", "KEV", _sum_if(V.is_kev.is_(True)), "number"),
        Col("max_cvss", "최고 CVSS", func.max(V.cvss_score), "number"),
        Col("total_open", "미조치 합계", func.count(), "number"),
        _src(),
    ],
    _vuln_assets_build,
    default_sort=("critical", "desc"),
    description="미조치(open/in_progress) 취약점이 있는 서버. 위험도별 건수는 확정(confirmed) 기준",
))

_reg(TableDef(
    "eol", "소프트웨어 EOL",
    _srv() + [
        Col("component_type", "대상 유형", EolFinding.component_type, "badge", filter="select"),
        Col("product", "제품", EolFinding.product, search=True, filter="select"),
        Col("version", "설치 버전", EolFinding.version),
        Col("cycle", "릴리스 주기", EolFinding.cycle),
        Col("status", "지원 상태", EolFinding.status, "badge", filter="select"),
        Col("eol_date", "지원 종료일", EolFinding.eol_date),
        Col("latest", "주기 내 최신 버전", EolFinding.latest),
        Col("evaluated_at", "평가 시각", EolFinding.evaluated_at, "datetime"),
        _src(EolFinding.data_source),
    ],
    _child(EolFinding),
    default_sort=("status", "asc"),
    description="endoflife.date 수명주기 기준. unknown=공개 수명주기 정보 없음(벤더 확인 필요)",
))


# --------------------------------------------------------------------------
# operations
# --------------------------------------------------------------------------
_reg(TableDef(
    "sync_runs", "동기화 이력",
    [
        Col("sync_id", "ID", SyncRun.id, "number"),
        Col("source", "대상", SyncRun.source, "badge", filter="select"),
        Col("status", "결과", SyncRun.status, "badge", filter="select"),
        Col("started_at", "시작", SyncRun.started_at, "datetime"),
        Col("finished_at", "종료", SyncRun.finished_at, "datetime"),
        Col("items_fetched", "조회 건수", SyncRun.items_fetched, "number"),
        Col("items_changed", "반영 건수", SyncRun.items_changed, "number"),
        Col("triggered_by", "실행 주체", SyncRun.triggered_by, filter="select"),
        Col("message", "메시지", SyncRun.message, search=True),
    ],
    lambda stmt: stmt.select_from(SyncRun),
    default_sort=("started_at", "desc"),
))

_reg(TableDef(
    "audit_logs", "감사 로그",
    [
        Col("audit_id", "ID", AuditLog.id, "number", hidden=True, export=False),
        Col("ts", "시각", AuditLog.ts, "datetime"),
        Col("username", "사용자", AuditLog.username, search=True, filter="select"),
        Col("role", "역할", AuditLog.role, "badge", filter="select"),
        Col("category", "분류", AuditLog.category, "badge", filter="select"),
        Col("action", "행위", AuditLog.action, search=True),
        Col("method", "메서드", AuditLog.method, "badge", filter="select"),
        Col("path", "경로", AuditLog.path, search=True),
        Col("status_code", "응답 코드", AuditLog.status_code, "number", filter="text"),
        Col("client_ip", "접속 IP", AuditLog.client_ip, search=True),
        Col("detail", "상세", AuditLog.detail, "json"),
    ],
    lambda stmt: stmt.select_from(AuditLog),
    default_sort=("ts", "desc"),
    min_role="admin",
))

_reg(TableDef(
    "users", "사용자",
    [
        Col("user_id", "ID", User.id, "number", hidden=True, export=False),
        Col("username", "아이디", User.username, search=True),
        Col("full_name", "이름", User.full_name, search=True),
        Col("email", "이메일", User.email, search=True),
        Col("role", "역할", User.role, "badge", filter="select"),
        Col("is_active", "활성", User.is_active, "bool", filter="select"),
        Col("must_change_password", "비밀번호 변경 필요", User.must_change_password, "bool"),
        Col("last_login_at", "최근 로그인", User.last_login_at, "datetime"),
        Col("created_at", "생성일", User.created_at, "datetime"),
    ],
    lambda stmt: stmt.select_from(User),
    default_sort=("username", "asc"),
    min_role="admin",
))


def _cloud_build(stmt: Select) -> Select:
    return (
        stmt.select_from(CloudResource)
        .join(CloudAccount, CloudAccount.id == CloudResource.account_id)
        .outerjoin(E, E.id == CloudResource.environment_id)
    )


_reg(TableDef(
    "cloud_resources", "클라우드 리소스",
    [
        Col("resource_pk", "ID", CloudResource.id, "number", hidden=True, export=False),
        Col("account", "계정", CloudAccount.name, filter="select"),
        Col("resource_type", "유형", CloudResource.resource_type, "badge", filter="select"),
        Col("resource_id", "리소스 ID", CloudResource.resource_id, search=True),
        Col("name", "이름", CloudResource.name, search=True),
        Col("region", "리전", CloudResource.region, filter="select"),
        Col("vpc_id", "VPC", CloudResource.vpc_id, search=True, filter="select"),
        Col("environment", "환경", E.name, filter="select"),
        Col("summary", "요약", CloudResource.summary, search=True),
        Col("data", "원본 속성", CloudResource.data, "json", hidden=True),
        Col("last_seen_at", "최근 확인", CloudResource.last_seen_at, "datetime"),
    ],
    _cloud_build,
    default_sort=("resource_type", "asc"),
    description="클라우드 API(읽기 전용)로 수집한 VPC/서브넷/인스턴스/보안그룹",
))


# --------------------------------------------------------------------------
# engine
# --------------------------------------------------------------------------
def get_table(table_id: str) -> TableDef:
    td = TABLES.get(table_id)
    if td is None:
        raise TableError(f"unknown table: {table_id}")
    return td


def _subquery(td: TableDef):
    stmt = select(*[c.expr.label(c.key) for c in td.cols])
    return td.build(stmt).subquery("t")


def _convert(col: Col, raw: str):
    try:
        if col.type == "bool":
            return raw.strip().lower() in ("1", "true", "yes", "y")
        if col.type in ("number", "mb", "gb", "pct", "duration"):
            f = float(raw)
            return int(f) if f.is_integer() else f
        if col.type == "datetime":
            d = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return d.astimezone(timezone.utc).replace(tzinfo=None) if d.tzinfo else d
    except ValueError as exc:
        raise TableError(f"invalid value for {col.key}: {raw}") from exc
    return raw


def _apply_filters(td: TableDef, sq, stmt: Select, params: Mapping[str, str]) -> Select:
    q = (params.get("q") or "").strip()
    if q:
        conds = []
        for c in td.cols:
            if c.search:
                column = sq.c[c.key]
                if c.type != "text":
                    column = cast(column, String)
                conds.append(column.icontains(q, autoescape=True))
        if conds:
            stmt = stmt.where(or_(*conds))
    for name, raw in params.items():
        if not name.startswith("f_") or raw is None or raw == "":
            continue
        key, _, op = name[2:].partition("__")
        col = td.by_key.get(key)
        if col is None:
            raise TableError(f"unknown filter column: {key}")
        column = sq.c[key]
        if op == "":
            if col.filter != "select" and col.type in ("text", "url"):
                stmt = stmt.where(column.icontains(raw, autoescape=True))
            else:
                values = [_convert(col, v) for v in raw.split(",") if v != ""]
                conds = []
                plain = [v for v in values if v != "(없음)"]
                if plain:
                    conds.append(column.in_(plain))
                if len(plain) != len(values):
                    conds.append(column.is_(None))
                stmt = stmt.where(or_(*conds))
        elif op in ("gte", "lte", "gt", "lt", "ne"):
            v = _convert(col, raw)
            stmt = stmt.where(
                {"gte": column >= v, "lte": column <= v, "gt": column > v, "lt": column < v, "ne": column != v}[op]
            )
        elif op == "days":
            try:
                days = float(raw)
            except ValueError as exc:
                raise TableError(f"invalid days value: {raw}") from exc
            stmt = stmt.where(column >= utcnow() - timedelta(days=days))
        elif op == "null":
            want_null = raw.strip().lower() in ("1", "true", "yes")
            stmt = stmt.where(column.is_(None) if want_null else column.is_not(None))
        else:
            raise TableError(f"unknown filter operator: {op}")
    return stmt


def _jsonable(v):
    if isinstance(v, datetime):
        return v.isoformat(timespec="seconds") + "Z"
    if isinstance(v, date):
        return v.isoformat()
    if isinstance(v, (bytes, bytearray)):
        return None
    return v


def meta(db: Session, td: TableDef, with_options: bool = True) -> dict:
    sq = _subquery(td)
    cols = []
    for c in td.cols:
        item = {
            "key": c.key, "label": c.label, "type": c.type, "hidden": c.hidden, "filter": c.filter,
            "link": c.link, "searchable": c.search,
        }
        if with_options and c.filter == "select":
            column = sq.c[c.key]
            values = db.execute(
                select(column, func.count()).group_by(column).order_by(func.count().desc()).limit(300)
            ).all()
            item["options"] = [{"value": _jsonable(v), "count": n} for v, n in values]
        cols.append(item)
    return {
        "id": td.id, "title": td.title, "description": td.description, "columns": cols,
        "default_sort": {"key": td.default_sort[0], "order": td.default_sort[1]},
    }


def _ordered(td: TableDef, sq, stmt: Select, params: Mapping[str, str]) -> Select:
    sort = params.get("sort") or td.default_sort[0]
    order = (params.get("order") or (td.default_sort[1] if sort == td.default_sort[0] else "asc")).lower()
    col = td.by_key.get(sort)
    if col is None:
        raise TableError(f"unknown sort column: {sort}")
    column = sq.c[col.sort_key or col.key]
    primary = column.desc().nulls_last() if order == "desc" else column.asc().nulls_last()
    first_key = td.cols[0].key
    return stmt.order_by(primary, sq.c[first_key].asc())


def query(db: Session, td: TableDef, params: Mapping[str, str]) -> dict:
    sq = _subquery(td)
    base = _apply_filters(td, sq, select(sq), params)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    try:
        page = max(1, int(params.get("page") or 1))
        page_size = min(MAX_PAGE_SIZE, max(1, int(params.get("page_size") or 50)))
    except ValueError as exc:
        raise TableError("invalid pagination") from exc
    stmt = _ordered(td, sq, base, params).limit(page_size).offset((page - 1) * page_size)
    rows = [{k: _jsonable(v) for k, v in r._mapping.items()} for r in db.execute(stmt)]
    return {"table": td.id, "total": total, "page": page, "page_size": page_size, "rows": rows}


def fetch_rows(db: Session, td: TableDef, params: Mapping[str, str], limit: int = MAX_EXPORT_ROWS) -> list[dict]:
    sq = _subquery(td)
    stmt = _ordered(td, sq, _apply_filters(td, sq, select(sq), params), params).limit(limit)
    return [dict(r._mapping) for r in db.execute(stmt)]


# --------------------------------------------------------------------------
# Excel
# --------------------------------------------------------------------------
_HEADER_FILL = PatternFill("solid", fgColor="1E3A5F")
_HEADER_FONT = Font(bold=True, color="FFFFFF")
_ILLEGAL = dict.fromkeys(i for i in range(32) if i not in (9, 10, 13))


def excel_value(v, col_type: str = "text"):
    if v is None:
        return None
    if isinstance(v, bool):
        return "Y" if v else "N"
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v)[:32000]
    if isinstance(v, dict):
        return json.dumps(v, ensure_ascii=False, default=str)[:32000]
    if isinstance(v, str):
        v = v.translate(_ILLEGAL)[:32000]
        # neutralise spreadsheet formula injection from collected (untrusted) strings
        return "'" + v if v[:1] in ("=", "+", "-", "@") and col_type != "number" else v
    return v


def write_sheet(ws, columns: list[tuple[str, str, str]], rows: list[dict]) -> None:
    """columns: (key, label, type)"""
    ws.append([label for _, label, _ in columns])
    for cell in ws[1]:
        cell.fill, cell.font = _HEADER_FILL, _HEADER_FONT
        cell.alignment = Alignment(vertical="center")
    widths = [max(8, len(label) * 2) for _, label, _ in columns]
    for n, row in enumerate(rows):
        values = [excel_value(row.get(key), ctype) for key, _, ctype in columns]
        ws.append(values)
        if n < 300:
            for i, v in enumerate(values):
                if v is not None:
                    widths[i] = max(widths[i], min(60, len(str(v)) + 2))
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A2"
    if rows:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(columns))}{len(rows) + 1}"


def export_columns(td: TableDef) -> list[tuple[str, str, str]]:
    return [(c.key, c.label, c.type) for c in td.cols if c.export]


def info_sheet(wb: Workbook, title: str, username: str | None, lines: list[tuple[str, Any]]) -> None:
    ws = wb.create_sheet("정보")
    ws.append(["항목", "값"])
    for cell in ws[1]:
        cell.fill, cell.font = _HEADER_FILL, _HEADER_FONT
    ws.append(["문서", title])
    ws.append(["생성 시각(UTC)", utcnow().strftime("%Y-%m-%d %H:%M:%S")])
    ws.append(["생성자", username or "-"])
    for k, v in lines:
        ws.append([k, excel_value(v)])
    ws.append(["데이터 출처 안내", "'데이터 출처'가 sample 인 행은 테스트용 샘플 데이터이며 실제 수집 데이터가 아닙니다."])
    ws.column_dimensions["A"].width = 24
    ws.column_dimensions["B"].width = 100


def export_xlsx(db: Session, td: TableDef, params: Mapping[str, str], username: str | None = None) -> bytes:
    rows = fetch_rows(db, td, params)
    wb = Workbook()
    ws = wb.active
    ws.title = td.title[:31].replace("/", "-")
    write_sheet(ws, export_columns(td), rows)
    applied = {k: v for k, v in params.items() if (k.startswith("f_") or k == "q") and v}
    info_sheet(wb, td.title, username, [("행 수", len(rows)), ("적용 필터", applied or "없음")])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
