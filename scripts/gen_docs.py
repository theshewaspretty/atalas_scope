"""Generates docs/DB_SCHEMA.md and docs/API.md from the code, so the documents cannot drift.

    python scripts/gen_docs.py
"""
from __future__ import annotations

import inspect
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
# never touch the real database / scheduler while generating documents
os.environ["INFRA_DATABASE_URL"] = f"sqlite:///{Path(tempfile.mkdtemp()).as_posix()}/docs.db"
os.environ["INFRA_SCHEDULER_ENABLED"] = "false"

from app import deps, models  # noqa: E402
from app.database import Base  # noqa: E402
from app.main import app  # noqa: E402
from app.services.tables import TABLES  # noqa: E402

GROUPS = [
    ("계정 · 감사 · 설정", ["users", "audit_logs", "settings"],
     "웹 사용자(RBAC), 감사 로그(로그인·변경·데이터 접근), 시스템 설정."),
    ("환경 · Agent", ["environments", "subnets", "enrollment_tokens", "agents"],
     "On-Premises / VPC 환경과 서브넷, Agent 등록 토큰(해시만 저장), Agent(비밀키는 Fernet 암호화)."),
    ("서버 인벤토리 (현재 상태)", [
        "servers", "server_disks", "server_filesystems", "server_interfaces", "server_routes", "server_ports",
        "server_connections", "server_processes", "server_services", "server_packages", "server_accounts",
        "middleware_instances", "database_instances"],
     "정규화된 최신 인벤토리. 수집 시 섹션 단위로 동기화(추가/변경/삭제)되며, 변경은 asset_changes에 기록된다."),
    ("수집 이력 · 변경 이력", ["collection_runs", "collection_snapshots", "asset_changes"],
     "수집 1회 = collection_runs 1행. 원본 payload는 collection_snapshots에 서버당 최근 N개 보관(SHA-256 포함)."),
    ("토폴로지", ["topology_links", "discovered_hosts"],
     "서버 간 연결(confidence = confirmed: 실제 소켓 관측 / inferred: 설정 파일 기반)과 Agent가 없는 미등록 호스트."),
    ("취약점 · EOL", [
        "product_catalog", "vulnerabilities", "vulnerability_affects", "kev_entries", "advisories", "asset_findings",
        "finding_history", "eol_cycles", "eol_findings", "sync_runs"],
     "제품↔CPE 매핑, CVE/CVSS(NVD), 영향 버전 범위, CISA KEV, KISA·벤더 권고, 자산별 진단 결과와 조치 이력, EOL, 동기화 이력."),
    ("클라우드 API", ["cloud_accounts", "cloud_resources"],
     "클라우드 계정(자격증명은 저장하지 않음)과 읽기 전용 API로 수집한 리소스."),
]


def schema_md() -> str:
    tables = Base.metadata.tables
    docs = {
        m.__tablename__: inspect.cleandoc(vars(m)["__doc__"])
        for m in vars(models).values()
        if inspect.isclass(m) and hasattr(m, "__tablename__") and vars(m).get("__doc__")  # own docstring only
    }
    out = [
        "# DB 스키마", "",
        "> 이 문서는 `python scripts/gen_docs.py`가 SQLAlchemy 모델(`backend/app/models.py`)에서 생성합니다. 직접 수정하지 마세요.", "",
        "- 기본 DB: SQLite(`backend/data/infra_inventory.db`, 단일 노드·검증용). 운영: PostgreSQL (`INFRA_DATABASE_URL`).",
        "- 스키마는 백엔드 시작 시 `Base.metadata.create_all()`로 생성됩니다. (스키마 변경 마이그레이션 도구(Alembic)는 아직 포함되지 않았습니다.)",
        "- 모든 시각은 UTC. `data_source` 컬럼: `agent`(Agent 수집) · `cloud_api` · `manual` · `agent_derived`(수집값에서 계산) · `sample`(테스트용 샘플).",
        "", "## 관계 개요", "", "```mermaid", "erDiagram",
        "  environments ||--o{ subnets : contains", "  environments ||--o{ servers : places", "  subnets ||--o{ servers : places",
        "  servers ||--o| agents : reports", "  servers ||--o{ middleware_instances : runs", "  servers ||--o{ database_instances : runs",
        "  servers ||--o{ server_ports : listens", "  servers ||--o{ collection_runs : collected_by", "  collection_runs ||--o| collection_snapshots : raw",
        "  servers ||--o{ asset_changes : history", "  servers ||--o{ topology_links : source_or_target",
        "  vulnerabilities ||--o{ vulnerability_affects : ranges", "  vulnerabilities ||--o{ asset_findings : matched",
        "  servers ||--o{ asset_findings : affected", "  asset_findings ||--o{ finding_history : workflow",
        "  product_catalog ||--o{ eol_cycles : lifecycle", "  servers ||--o{ eol_findings : lifecycle",
        "  cloud_accounts ||--o{ cloud_resources : discovers", "```", "",
    ]
    seen: set[str] = set()
    for title, names, desc in GROUPS:
        out += [f"## {title}", "", desc, ""]
        for name in names:
            t = tables[name]
            seen.add(name)
            out += [f"### `{name}`", ""]
            if docs.get(name):
                out += [docs[name].replace("\n", " "), ""]
            out += ["| 컬럼 | 타입 | NULL | 키 / 기본값 |", "|---|---|---|---|"]
            for c in t.columns:
                notes = []
                if c.primary_key:
                    notes.append("PK")
                notes += [f"FK → `{fk.column.table.name}.{fk.column.name}`" + (f" ({fk.ondelete})" if fk.ondelete else "") for fk in c.foreign_keys]
                if c.unique:
                    notes.append("UNIQUE")
                if c.index:
                    notes.append("INDEX")
                if c.default is not None and getattr(c.default, "is_scalar", False):
                    notes.append(f"기본값 `{c.default.arg}`")
                out.append(f"| `{c.name}` | {c.type} | {'Y' if c.nullable else 'N'} | {', '.join(notes)} |")
            extra = [f"UNIQUE({', '.join(col.name for col in con.columns)})" for con in t.constraints
                     if con.__class__.__name__ == "UniqueConstraint" and len(con.columns) > 1]
            extra += [f"INDEX {ix.name}({', '.join(col.name for col in ix.columns)})" for ix in t.indexes if len(ix.columns) > 1]
            if extra:
                out += ["", "복합 제약/인덱스: " + " · ".join(f"`{e}`" for e in sorted(extra))]
            out.append("")
    missing = sorted(set(tables) - seen)
    if missing:
        raise SystemExit(f"gen_docs: 문서 그룹에 없는 테이블: {missing}")
    return "\n".join(out)


def _role(route) -> str:
    calls = []

    def walk(dep):
        for d in dep.dependencies:
            if d.call is not None:
                calls.append(d.call)
            walk(d)

    walk(route.dependant)
    for role, dep in (("admin", deps.require_admin), ("operator", deps.require_operator), ("viewer", deps.require_viewer)):
        if dep in calls:
            return role
    if deps.get_verified_agent in calls:
        return "Agent (HMAC 서명)"
    if deps.get_current_user in calls:
        return "로그인 사용자"
    if route.path.endswith("/enroll"):
        return "등록 토큰"
    return "없음"


def api_md() -> str:
    by_tag: dict[str, list] = {}
    routes = []
    for r in app.routes:
        # newer FastAPI keeps included routers as wrapper objects instead of flattening them
        inner = getattr(r, "original_router", None)
        routes += list(inner.routes) if inner is not None else [r]
    for r in routes:
        if not getattr(r, "methods", None) or not r.path.startswith("/api/"):
            continue
        by_tag.setdefault((r.tags or ["기타"])[0], []).append(r)
    out = [
        "# API 명세", "",
        "> 이 문서는 `python scripts/gen_docs.py`가 FastAPI 라우트에서 생성합니다. 요청/응답 스키마 전체는 실행 중인 서버의 "
        "`/docs`(Swagger UI) · `/openapi.json`에서 확인합니다.", "",
        "## 인증", "",
        "- **웹/운영 API** (`/api/v1/*`): `POST /api/v1/auth/login` → `access_token`(JWT HS256) → `Authorization: Bearer <token>`.",
        "  역할은 `admin` ⊃ `operator` ⊃ `viewer`. 아래 표의 \"권한\"은 필요한 최소 역할입니다.",
        "- **Agent API** (`/api/agent/v1/*`): 등록(`/enroll`)만 등록 토큰으로 호출하고, 이후 모든 요청은 Agent별 비밀키로 서명합니다.", "",
        "```text",
        "X-Agent-Id:        <agent_id (UUID)>",
        "X-Agent-Timestamp: <unix seconds>            # 서버 시각과 ±300초 이내",
        "X-Agent-Nonce:     <1회용 난수>               # 재전송(replay) 차단",
        "X-Agent-Signature: hex(HMAC-SHA256(secret, METHOD \\n PATH \\n TIMESTAMP \\n NONCE \\n SHA256(body)))",
        "```", "",
        "  본문은 gzip 가능(`Content-Encoding: gzip`)하며 서명은 전송되는 원본 바이트 기준입니다. 서버는 수신 본문의 SHA-256을 "
        "`collection_runs.payload_sha256`에 기록합니다(무결성 검증). 서버는 Agent에 명령을 내려보내지 않으며, 응답에는 수집/heartbeat 주기만 포함됩니다.", "",
        "## 통합 테이블 API", "",
        "모든 목록 화면은 하나의 엔진을 사용합니다: `GET /api/v1/tables/{table_id}` · `/meta` · `/export`(Excel).", "",
        "| 파라미터 | 의미 |", "|---|---|",
        "| `q` | 검색 대상 컬럼 전체에 대한 부분 일치 검색 |",
        "| `f_<컬럼>=a,b` | 값 일치(쉼표 = OR) |",
        "| `f_<컬럼>__gte` `__lte` `__gt` `__lt` `__ne` | 비교 |",
        "| `f_<컬럼>__days=N` | 최근 N일 이내 |",
        "| `f_<컬럼>__null=true|false` | NULL 여부 |",
        "| `sort`, `order=asc|desc` | 정렬 |",
        "| `page`, `page_size`(최대 500) | 페이지 |", "",
        "| table_id | 제목 | 최소 권한 |", "|---|---|---|",
    ]
    out += [f"| `{t.id}` | {t.title} | {getattr(t, 'min_role', None) or 'viewer'} |" for t in TABLES.values()]
    out.append("")
    titles = {"auth": "로그인 · 계정", "system": "상태 확인", "agent": "Agent 수집 채널", "inventory": "인벤토리 · 대시보드 · 토폴로지",
              "vulnerabilities": "취약점 관리", "admin": "관리(사용자·환경·Agent·클라우드·리포트)"}
    for tag, routes in by_tag.items():
        out += [f"## {titles.get(tag, tag)}", "", "| Method | Path | 권한 | 설명 |", "|---|---|---|---|"]
        for r in sorted(routes, key=lambda x: (x.path, sorted(x.methods))):
            doc = (inspect.getdoc(r.endpoint) or "").split("\n\n")[0].replace("\n", " ").replace("|", "\\|")
            for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
                out.append(f"| {m} | `{r.path}` | {_role(r)} | {doc or r.name.replace('_', ' ')} |")
        out.append("")
    return "\n".join(out)


def main() -> None:
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    (docs / "DB_SCHEMA.md").write_text(schema_md() + "\n", encoding="utf-8")
    (docs / "API.md").write_text(api_md() + "\n", encoding="utf-8")
    print("docs/DB_SCHEMA.md, docs/API.md 생성 완료")


if __name__ == "__main__":
    main()
