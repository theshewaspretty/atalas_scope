# 아키텍처

통합 IT 인프라 자산관리(CMDB + ITAM) 및 취약점 진단 플랫폼의 구성 요소, 역할, 데이터 흐름, 보안 설계를 설명합니다.
DB 스키마는 [DB_SCHEMA.md](DB_SCHEMA.md), API는 [API.md](API.md), 화면 설계는 [UI_DESIGN.md](UI_DESIGN.md)를 참고하세요.

## 1. 전체 구성

```mermaid
flowchart LR
  subgraph Targets["수집 대상 (On-Premises / Cloud VPC 1~N)"]
    A1["Inventory Agent<br/>(Windows)"]
    A2["Inventory Agent<br/>(Linux)"]
  end
  subgraph Central["중앙 서버 (backend 프로세스)"]
    AMS["Agent Management<br/>/api/agent/v1"]
    ING["Ingest · 정규화 · 변경 감지"]
    API["Backend API<br/>/api/v1 (JWT + RBAC)"]
    TOPO["Topology Engine"]
    VME["Vulnerability Analysis Engine"]
    SCH["Data Collection Scheduler"]
    REP["Reporting Engine"]
    CLD["Cloud Connector (읽기 전용)"]
    DB[("Inventory DB<br/>SQLite / PostgreSQL")]
  end
  FE["Web Frontend<br/>(React SPA)"]
  FEEDS["NVD · CISA KEV · KISA 보호나라 · endoflife.date"]
  CAPI["Cloud API (AWS EC2 Describe*)"]

  A1 -- "HTTPS + HMAC 서명 (push only)" --> AMS
  A2 -- "HTTPS + HMAC 서명 (push only)" --> AMS
  AMS --> ING --> DB
  ING --> TOPO --> DB
  ING -- "수집 직후 해당 서버 재매칭" --> VME
  SCH --> VME
  SCH --> CLD --> DB
  VME <--> DB
  FEEDS -- "HTTPS (주기 동기화 / 수동 업로드)" --> VME
  CAPI --> CLD
  FE -- "REST (HTTPS)" --> API
  API <--> DB
  API --> REP
```

## 2. 구성 요소와 역할

| 구성 요소 | 구현 위치 | 역할 |
|---|---|---|
| Web Frontend | `frontend/` (React + TypeScript + Tailwind + React Flow + ECharts) | 대시보드, 인벤토리 테이블, 서버 상세, 토폴로지, 취약점·조치 관리, Agent/설정 관리, 리포트 다운로드 |
| Backend API Server | `backend/app/main.py`, `routers/` (FastAPI) | REST API, JWT 인증, RBAC, 감사 로그, 빌드된 프론트엔드 제공 |
| Agent Management Server | `routers/agent_api.py`, `services/agents.py` | 등록 토큰 검증, Agent 고유 ID·비밀키 발급, HMAC 서명·nonce·시각 검증, heartbeat, Agent 상태(online/offline) 판정, 수집 주기 전달 |
| Server Inventory Collection Agent | `agent/infra_agent/` (Python, psutil) | 읽기 전용 수집. OS별 collector + 미들웨어/DB 탐지 플러그인. 서버로 push만 수행 |
| Data Collection Scheduler | `services/scheduler.py` (APScheduler, 프로세스 내부) | Agent 상태 갱신(1분), 피드/클라우드 동기화 도래 확인(10분), 정리 작업(1일) |
| Inventory Database | `models.py`, `database.py` (SQLAlchemy 2) | 정규화된 현재 인벤토리 + 수집 이력 + 원본 스냅샷 + 변경 이력 |
| Ingest / 정규화 | `services/ingest.py` | payload 검증, 섹션별 동기화(추가/변경/삭제), 중복 제거, 변경 이력 기록, 서버 식별(`asset_key`) |
| Vulnerability Analysis Engine | `services/vuln_match.py`, `services/versions.py` | 인벤토리 구성요소(OS/미들웨어/DB/패키지) ↔ CPE 버전 범위 매칭. **수집과 분리**되어 CVE DB 갱신만으로 재평가 가능 |
| CVE/CVSS/KISA Data Integration | `services/vuln_sync.py`, `services/eol.py` | NVD API 2.0, CISA KEV, KISA 보호나라 RSS, endoflife.date 동기화 + 수동 업로드(NVD JSON / CSV) |
| Topology Visualization Engine | `services/topology.py` + `frontend/src/pages/Topology.tsx` | 수집된 연결/설정에서 서버 간 링크 생성(확인/추정 구분), 미등록 호스트 탐지, 계층형 구성도 렌더링 |
| Reporting Engine | `services/reports.py` | Excel(openpyxl) / PDF(reportlab) 10종. 테이블 엔진과 같은 정의를 재사용 |
| Cloud Connector | `services/cloud.py` | 클라우드 API(현재 AWS EC2 Describe*)로 VPC/서브넷/인스턴스/보안그룹 수집 → 환경 매핑, Agent 없는 인스턴스 탐지 |

## 3. 데이터 흐름

### 3.1 Agent 등록과 수집

```mermaid
sequenceDiagram
  participant Adm as 관리자(Web)
  participant S as 중앙 서버
  participant A as Agent
  Adm->>S: 등록 토큰 발급 (환경 지정, 만료/횟수 제한)
  S-->>Adm: 토큰 원문 1회 표시 (서버에는 SHA-256 해시만 저장)
  A->>S: POST /api/agent/v1/enroll (토큰, 호스트명)
  S-->>A: agent_id(UUID) + secret (서버에는 Fernet 암호화 저장)
  loop 수집 주기 (기본 1시간, 서버에서 변경 가능)
    A->>A: 읽기 전용 수집 → JSON → gzip
    A->>S: POST /inventory (HMAC-SHA256 서명, timestamp, nonce)
    S->>S: 서명/재전송 검증 → SHA-256 기록 → 정규화 → 변경 감지 → 토폴로지 갱신 → 취약점 재매칭
    S-->>A: run_id, 변경 건수, 다음 수집/heartbeat 주기
  end
  A->>S: POST /heartbeat (5분)
```

- 서버는 Agent에게 **명령을 내려보내지 않습니다.** 응답에 담기는 것은 수집/heartbeat 주기뿐입니다(원격 명령 실행·자동 패치 기능 없음).
- 수집 섹션 하나가 실패해도 나머지는 전송됩니다. 실패한 섹션은 payload에서 빠지고, 서버는 **받은 섹션만** 갱신합니다(실패한 섹션의 기존 데이터를 지우지 않음). 해당 수집은 `partial`로 기록됩니다.

### 3.2 정규화 · 중복 제거 · 이력

- **서버 식별**: `asset_key`(machine-id / Windows MachineGuid 기반)로 동일 서버를 식별합니다. Agent를 재등록해도 같은 서버 행에 연결됩니다.
- **하위 항목 동기화**: 디스크, NIC, 포트, 프로세스, 서비스, 패키지, 계정, 미들웨어, DB 각각 자연키로 비교해 추가/변경/삭제를 반영합니다.
- **변경 이력**(`asset_changes`): 최초 수집(baseline)은 기록하지 않고, 이후 수집에서 달라진 항목만 기록합니다. PID·임시 포트(ephemeral)처럼 매번 바뀌는 값은 저장은 하되 변경 이력에서는 제외합니다.
- **수집 이력**(`collection_runs`) + **원본 스냅샷**(`collection_snapshots`, 서버당 최근 30개): payload SHA-256, 크기, 섹션별 건수, 오류를 보관합니다.
- **데이터 출처**: 모든 주요 행에 `data_source`가 있어 실제 수집(`agent`, `cloud_api`)과 샘플(`sample`)을 구분합니다. UI/리포트는 샘플을 항상 표시하고 제외 필터를 제공합니다.

### 3.3 취약점 진단

```mermaid
flowchart LR
  INV["인벤토리 구성요소<br/>(OS 빌드, 미들웨어/DB/패키지 버전)"] --> CAT["product_catalog<br/>제품 키 ↔ CPE vendor:product"]
  NVD["NVD CVE + CPE 범위"] --> AFF["vulnerability_affects"]
  CAT --> M{"버전 비교"}
  AFF --> M
  M -- "범위 일치" --> C["confirmed"]
  M -- "범위 없음 / 조건부 / 배포판 패키지 / 비교 불확실" --> R["needs_review (추가 확인 필요)"]
  M -- "범위 밖" --> X["매칭 안 함"]
  KEV["CISA KEV"] --> F["asset_findings"]
  C --> F
  R --> F
```

- NVD는 **인벤토리에 실제로 존재하는 제품만** 조회합니다(전체 CVE를 내려받지 않음). 새 제품이 수집되면 다음 동기화 때 추가됩니다.
- 판정 원칙: 제품과 버전이 NVD 영향 범위에 **정확히 들어갈 때만** `confirmed`. 다음은 `needs_review`(추가 확인 필요)로 분류하며 위험도 집계(Critical/High…)에서 제외합니다.
  - 영향 버전 범위가 지정되지 않은 CPE (정책으로 `무시`도 선택 가능)
  - 특정 플랫폼/구성 조건부 CPE
  - 배포판 패키지(RHEL/Ubuntu 등은 보안 패치를 백포트하므로 버전 문자열만으로 판단 불가)
  - 버전 형식이 달라 비교 결과가 불확실하거나, 업데이트/세부 빌드 조건 확인이 필요한 경우
- 버전을 수집하지 못한 구성요소와 CPE 매핑이 없는 제품은 매칭에서 제외되며, "취약점 없음"이 아니라 **진단되지 않음**으로 표시합니다(피드 동기화 → 매칭 커버리지).
- 구성요소가 사라지거나 수정 버전으로 올라가면 finding은 `is_present=false`로 바뀌고, 미조치 상태였다면 자동 종결(`resolved`) 처리와 함께 이력(`finding_history`)이 남습니다.
- 한계: Windows는 OS 빌드 번호로 매칭하므로, 선택 기능의 취약점(예: IIS를 설치하지 않은 서버의 IIS 취약점)도 해당 빌드에 포함되어 있으면 `confirmed`로 표시됩니다. 실제 노출 여부는 기능 설치 여부로 추가 판단해야 합니다. 벤더 권고 포맷(OVAL/CSAF) 자동 연동은 포함되지 않았고, 벤더 권고는 수동 업로드(CSV)로 반영합니다.

### 3.4 토폴로지

- 계층: 환경(On-Premises / VPC) → 서브넷 → 서버 → OS → 미들웨어 → DB. 환경과 서브넷은 데이터이므로 VPC·서버가 늘어나도 개발이 필요 없습니다.
- 서브넷은 Agent가 보고한 IP/넷마스크에서 자동 식별(`agent_derived`)하거나 관리자가 등록하며, 클라우드 API 연동 시 실제 서브넷으로 대체됩니다.
- 연결(`topology_links`)의 신뢰도:
  - `confirmed` **확인된 연결**: Agent가 실제 TCP 연결(소켓)을 관측한 경우.
  - `inferred` **추정된 연결**: 설정 파일(JDBC URL, proxy_pass, 리스너 설정 등)에서 접속 대상을 유추한 경우. 실제 통신 여부는 확인되지 않았습니다.
- 대상 IP가 관리 서버가 아니면 `discovered_hosts`(미등록 호스트)로 기록합니다.

## 4. 보안 설계

| 요구사항 | 구현 |
|---|---|
| Agent ↔ 서버 TLS | Agent는 HTTPS만 허용(TLS 1.2+, 시스템 CA 또는 `--ca-file`). 평문 HTTP는 `--allow-insecure-http`를 명시한 시험 환경에서만. 서버는 `INFRA_REQUIRE_HTTPS_FOR_AGENTS=true`로 강제. **인증서 검증을 끄는 옵션은 없음** |
| Agent 인증·등록 관리 | 만료/횟수 제한 등록 토큰(해시 저장), 등록 실패 속도 제한, Agent 폐기(revoke) |
| Agent별 고유 식별자 | 등록 시 UUID 발급 + 서버별 `asset_key` |
| 수집 데이터 무결성 | 모든 요청에 HMAC-SHA256(메서드·경로·시각·nonce·본문 해시) 서명, ±300초 시각 검증, nonce 재사용 차단, payload SHA-256 기록 |
| 최소 권한 수집 | Agent는 읽기 전용. 고정된 조회 명령만 실행(셸 미사용), DB에 접속하지 않음, 서버에서 명령을 받지 않음 |
| 민감정보 미수집·마스킹 | 프로세스 명령줄·설정값의 비밀번호/토큰/키 패턴을 Agent에서 마스킹 후 전송. DB 비밀번호·인증 토큰은 수집 대상이 아님 |
| RBAC | `admin` / `operator` / `viewer`. 변경 API는 역할 검사, 마지막 관리자 보호 |
| 인증정보 암호화 | 사용자 비밀번호 bcrypt, Agent 비밀키 Fernet(AES) 암호화, 등록 토큰 SHA-256 해시 |
| API 인증 | JWT(HS256, 기본 8시간), 초기 비밀번호 변경 강제, 비밀번호 정책 |
| 감사 로그·데이터 접근 이력 | 로그인, 모든 변경 요청, Excel/리포트 다운로드·원본 스냅샷 조회 등 데이터 접근을 `audit_logs`에 기록 |
| 외부 피드 통신 | HTTPS + OS 신뢰 저장소 또는 `INFRA_CA_BUNDLE`. 검증 비활성화 없음 |
| 클라우드 자격증명 | 시스템에 저장하지 않음. 백엔드 서버의 표준 자격증명 체인(IAM Role 등)을 사용, Describe* 호출만 수행 |

## 5. 확장 방법

- **새 VPC / 환경**: System Settings → 환경·서브넷에서 추가(또는 `POST /api/v1/admin/environments`). 등록 토큰에 환경을 지정하거나 CIDR로 자동 배치.
- **새 미들웨어/DB 탐지**: `agent/infra_agent/plugins/{middleware,database}/`에 `Detector` 하위 클래스를 추가하면 자동 발견됩니다. 서버 쪽은 `product_catalog`에 제품 키 ↔ CPE 매핑을 추가(화면에서 가능).
- **새 OS**: `agent/infra_agent/collectors/`에 collector 추가.
- **새 클라우드**: `services/cloud.py`의 `PROVIDERS`에 수집 함수 등록.
- **새 목록 화면/리포트**: `services/tables.py`에 `TableDef` 등록 → API·검색·필터·정렬·Excel·화면이 함께 생깁니다.
- **규모 확장**: PostgreSQL 전환(`INFRA_DATABASE_URL`), API 워커 다중화 시 스케줄러는 1개 프로세스에서만 실행. 대량 Agent 환경에서는 ingest를 작업 큐(예: Redis 기반)로 분리하는 것을 권장하며, 현재는 요청 내에서 동기 처리합니다.

## 6. 현재 구현 범위와 제약

- DB: 기본 SQLite. PostgreSQL은 코드상 지원하지만 이 저장소에서 **실행 검증은 하지 못했습니다**.
- Redis / Docker 이미지: 포함되지 않았습니다(스케줄러는 프로세스 내부 APScheduler).
- Agent는 Python 배포입니다(대상 서버에 Python과 psutil 필요. Python 3.11에서만 검증했으며 더 낮은 버전은 확인하지 못했습니다). 단일 실행 파일 패키징(PyInstaller 등)과 서비스 등록 스크립트는 포함되지 않았습니다.
- 스키마 마이그레이션 도구(Alembic)는 포함되지 않았습니다.
- 검증 상태(실제 실행 / 단위 테스트만 / 미검증)는 [README](../README.md#검증-상태)에 정리되어 있습니다.
