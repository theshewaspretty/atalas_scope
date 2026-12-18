# DB 스키마

> 이 문서는 `python scripts/gen_docs.py`가 SQLAlchemy 모델(`backend/app/models.py`)에서 생성합니다. 직접 수정하지 마세요.

- 기본 DB: SQLite(`backend/data/infra_inventory.db`, 단일 노드·검증용). 운영: PostgreSQL (`INFRA_DATABASE_URL`).
- 스키마는 백엔드 시작 시 `Base.metadata.create_all()`로 생성됩니다. (스키마 변경 마이그레이션 도구(Alembic)는 아직 포함되지 않았습니다.)
- 모든 시각은 UTC. `data_source` 컬럼: `agent`(Agent 수집) · `cloud_api` · `manual` · `agent_derived`(수집값에서 계산) · `sample`(테스트용 샘플).

## 관계 개요

```mermaid
erDiagram
  environments ||--o{ subnets : contains
  environments ||--o{ servers : places
  subnets ||--o{ servers : places
  servers ||--o| agents : reports
  servers ||--o{ middleware_instances : runs
  servers ||--o{ database_instances : runs
  servers ||--o{ server_ports : listens
  servers ||--o{ collection_runs : collected_by
  collection_runs ||--o| collection_snapshots : raw
  servers ||--o{ asset_changes : history
  servers ||--o{ topology_links : source_or_target
  vulnerabilities ||--o{ vulnerability_affects : ranges
  vulnerabilities ||--o{ asset_findings : matched
  servers ||--o{ asset_findings : affected
  asset_findings ||--o{ finding_history : workflow
  product_catalog ||--o{ eol_cycles : lifecycle
  servers ||--o{ eol_findings : lifecycle
  cloud_accounts ||--o{ cloud_resources : discovers
```

## 계정 · 감사 · 설정

웹 사용자(RBAC), 감사 로그(로그인·변경·데이터 접근), 시스템 설정.

### `users`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `username` | VARCHAR(64) | N | UNIQUE, INDEX |
| `password_hash` | VARCHAR(128) | N |  |
| `full_name` | VARCHAR(128) | Y |  |
| `email` | VARCHAR(255) | Y |  |
| `role` | VARCHAR(16) | N | 기본값 `viewer` |
| `is_active` | BOOLEAN | N | 기본값 `True` |
| `must_change_password` | BOOLEAN | N | 기본값 `False` |
| `created_at` | DATETIME | N |  |
| `last_login_at` | DATETIME | Y |  |

### `audit_logs`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `ts` | DATETIME | N | INDEX |
| `username` | VARCHAR(64) | Y | INDEX |
| `role` | VARCHAR(16) | Y |  |
| `category` | VARCHAR(24) | N | INDEX |
| `action` | VARCHAR(64) | N |  |
| `method` | VARCHAR(8) | Y |  |
| `path` | VARCHAR(512) | Y |  |
| `status_code` | INTEGER | Y |  |
| `client_ip` | VARCHAR(64) | Y |  |
| `detail` | JSON | Y |  |

### `settings`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `key` | VARCHAR(64) | N | PK |
| `value` | JSON | Y |  |
| `updated_at` | DATETIME | N |  |

## 환경 · Agent

On-Premises / VPC 환경과 서브넷, Agent 등록 토큰(해시만 저장), Agent(비밀키는 Fernet 암호화).

### `environments`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `code` | VARCHAR(32) | N | UNIQUE |
| `name` | VARCHAR(128) | N |  |
| `env_type` | VARCHAR(16) | N |  |
| `provider` | VARCHAR(32) | Y |  |
| `region` | VARCHAR(64) | Y |  |
| `cloud_vpc_id` | VARCHAR(128) | Y | INDEX |
| `cidr` | VARCHAR(64) | Y |  |
| `description` | TEXT | Y |  |
| `sort_order` | INTEGER | N | 기본값 `0` |
| `data_source` | VARCHAR(16) | N | 기본값 `manual` |
| `created_at` | DATETIME | N |  |

### `subnets`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `environment_id` | BIGINT | N | FK → `environments.id` (CASCADE), INDEX |
| `name` | VARCHAR(128) | N |  |
| `cidr` | VARCHAR(64) | N |  |
| `cloud_subnet_id` | VARCHAR(128) | Y |  |
| `zone` | VARCHAR(64) | Y |  |
| `data_source` | VARCHAR(16) | N | 기본값 `manual` |
| `created_at` | DATETIME | N |  |

복합 제약/인덱스: `UNIQUE(environment_id, cidr)`

### `enrollment_tokens`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `name` | VARCHAR(128) | N |  |
| `token_hash` | VARCHAR(64) | N | UNIQUE |
| `token_prefix` | VARCHAR(16) | N |  |
| `environment_id` | BIGINT | Y | FK → `environments.id` (SET NULL) |
| `expires_at` | DATETIME | Y |  |
| `max_uses` | INTEGER | Y |  |
| `used_count` | INTEGER | N | 기본값 `0` |
| `revoked` | BOOLEAN | N | 기본값 `False` |
| `created_by` | VARCHAR(64) | Y |  |
| `created_at` | DATETIME | N |  |

### `agents`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `agent_uid` | VARCHAR(36) | N | UNIQUE, INDEX |
| `server_id` | BIGINT | Y | FK → `servers.id` (SET NULL), INDEX |
| `environment_id` | BIGINT | Y | FK → `environments.id` (SET NULL) |
| `hostname` | VARCHAR(255) | Y |  |
| `secret_enc` | TEXT | N |  |
| `version` | VARCHAR(32) | Y |  |
| `os_family` | VARCHAR(16) | Y |  |
| `status` | VARCHAR(16) | N | 기본값 `active` |
| `health` | VARCHAR(16) | N | 기본값 `never` |
| `collect_interval_sec` | INTEGER | N | 기본값 `3600` |
| `heartbeat_sec` | INTEGER | Y |  |
| `enrolled_at` | DATETIME | N |  |
| `last_seen_at` | DATETIME | Y |  |
| `last_collect_at` | DATETIME | Y |  |
| `last_ip` | VARCHAR(64) | Y |  |
| `last_error` | TEXT | Y |  |
| `data_source` | VARCHAR(16) | N | 기본값 `agent` |

## 서버 인벤토리 (현재 상태)

정규화된 최신 인벤토리. 수집 시 섹션 단위로 동기화(추가/변경/삭제)되며, 변경은 asset_changes에 기록된다.

### `servers`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `asset_key` | VARCHAR(128) | N | UNIQUE |
| `hostname` | VARCHAR(255) | N | INDEX |
| `fqdn` | VARCHAR(255) | Y |  |
| `environment_id` | BIGINT | Y | FK → `environments.id` (SET NULL), INDEX |
| `subnet_id` | BIGINT | Y | FK → `subnets.id` (SET NULL), INDEX |
| `primary_ip` | VARCHAR(64) | Y | INDEX |
| `primary_mac` | VARCHAR(32) | Y |  |
| `os_family` | VARCHAR(16) | Y | INDEX |
| `os_name` | VARCHAR(255) | Y |  |
| `os_distribution` | VARCHAR(64) | Y |  |
| `os_version` | VARCHAR(128) | Y |  |
| `os_build` | VARCHAR(128) | Y |  |
| `kernel_version` | VARCHAR(255) | Y |  |
| `architecture` | VARCHAR(32) | Y |  |
| `timezone` | VARCHAR(64) | Y |  |
| `boot_time` | DATETIME | Y |  |
| `uptime_seconds` | BIGINT | Y |  |
| `manufacturer` | VARCHAR(128) | Y |  |
| `model` | VARCHAR(128) | Y |  |
| `serial_number` | VARCHAR(128) | Y |  |
| `virtualization` | VARCHAR(64) | Y |  |
| `cpu_model` | VARCHAR(255) | Y |  |
| `cpu_sockets` | INTEGER | Y |  |
| `cpu_cores` | INTEGER | Y |  |
| `cpu_logical` | INTEGER | Y |  |
| `memory_total_mb` | BIGINT | Y |  |
| `swap_total_mb` | BIGINT | Y |  |
| `disk_total_gb` | FLOAT | Y |  |
| `default_gateway` | VARCHAR(64) | Y |  |
| `dns_servers` | JSON | Y |  |
| `firewall_status` | VARCHAR(32) | Y |  |
| `firewall_detail` | JSON | Y |  |
| `security_settings` | JSON | Y |  |
| `cloud_instance_id` | VARCHAR(128) | Y | INDEX |
| `data_source` | VARCHAR(16) | N | INDEX, 기본값 `agent` |
| `is_active` | BOOLEAN | N | 기본값 `True` |
| `first_seen_at` | DATETIME | N |  |
| `last_collected_at` | DATETIME | Y |  |
| `updated_at` | DATETIME | N |  |

### `server_disks`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `device` | VARCHAR(255) | N |  |
| `model` | VARCHAR(255) | Y |  |
| `serial` | VARCHAR(128) | Y |  |
| `media_type` | VARCHAR(32) | Y |  |
| `size_gb` | FLOAT | Y |  |

### `server_filesystems`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `mountpoint` | VARCHAR(512) | N |  |
| `device` | VARCHAR(512) | Y |  |
| `fstype` | VARCHAR(32) | Y |  |
| `total_gb` | FLOAT | Y |  |
| `used_gb` | FLOAT | Y |  |
| `use_pct` | FLOAT | Y |  |

### `server_interfaces`

One row per (interface, address).

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `name` | VARCHAR(255) | N |  |
| `mac` | VARCHAR(32) | Y |  |
| `family` | VARCHAR(8) | Y |  |
| `address` | VARCHAR(64) | Y | INDEX |
| `prefix` | INTEGER | Y |  |
| `netmask` | VARCHAR(64) | Y |  |
| `network_cidr` | VARCHAR(64) | Y |  |
| `is_up` | BOOLEAN | Y |  |
| `mtu` | INTEGER | Y |  |
| `speed_mbps` | INTEGER | Y |  |

### `server_routes`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `destination` | VARCHAR(64) | N |  |
| `gateway` | VARCHAR(64) | Y |  |
| `interface` | VARCHAR(255) | Y |  |
| `metric` | INTEGER | Y |  |

### `server_ports`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `protocol` | VARCHAR(8) | N |  |
| `address` | VARCHAR(64) | N |  |
| `port` | INTEGER | N |  |
| `pid` | INTEGER | Y |  |
| `process_name` | VARCHAR(255) | Y |  |

복합 제약/인덱스: `INDEX ix_server_ports_server_port(server_id, port)`

### `server_connections`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `protocol` | VARCHAR(8) | N |  |
| `local_address` | VARCHAR(64) | Y |  |
| `local_port` | INTEGER | Y |  |
| `remote_address` | VARCHAR(64) | Y | INDEX |
| `remote_port` | INTEGER | Y |  |
| `state` | VARCHAR(32) | Y |  |
| `pid` | INTEGER | Y |  |
| `process_name` | VARCHAR(255) | Y |  |

### `server_processes`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `pid` | INTEGER | N |  |
| `ppid` | INTEGER | Y |  |
| `name` | VARCHAR(255) | Y | INDEX |
| `username` | VARCHAR(255) | Y |  |
| `exe` | TEXT | Y |  |
| `cmdline` | TEXT | Y |  |
| `started_at` | DATETIME | Y |  |
| `memory_mb` | FLOAT | Y |  |

### `server_services`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `name` | VARCHAR(255) | N | INDEX |
| `display_name` | VARCHAR(512) | Y |  |
| `status` | VARCHAR(32) | Y |  |
| `start_type` | VARCHAR(32) | Y |  |
| `run_as` | VARCHAR(255) | Y |  |
| `exe_path` | TEXT | Y |  |

### `server_packages`

OS packages (kind=package) and installed software (kind=software).

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `kind` | VARCHAR(16) | N | INDEX |
| `name` | VARCHAR(255) | N | INDEX |
| `version` | VARCHAR(255) | Y |  |
| `arch` | VARCHAR(32) | Y |  |
| `vendor` | VARCHAR(255) | Y |  |
| `source` | VARCHAR(32) | Y |  |
| `install_date` | VARCHAR(32) | Y |  |
| `install_location` | TEXT | Y |  |

복합 제약/인덱스: `INDEX ix_server_packages_server_name(server_id, name)`

### `server_accounts`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `kind` | VARCHAR(8) | N |  |
| `name` | VARCHAR(255) | N |  |
| `account_id` | VARCHAR(128) | Y |  |
| `primary_group` | VARCHAR(128) | Y |  |
| `home` | VARCHAR(512) | Y |  |
| `shell` | VARCHAR(255) | Y |  |
| `is_admin` | BOOLEAN | Y |  |
| `disabled` | BOOLEAN | Y |  |
| `members` | JSON | Y |  |
| `description` | TEXT | Y |  |

### `middleware_instances`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `instance_key` | VARCHAR(512) | N |  |
| `product` | VARCHAR(64) | N | INDEX |
| `display_name` | VARCHAR(128) | Y |  |
| `vendor` | VARCHAR(128) | Y |  |
| `version` | VARCHAR(128) | Y |  |
| `version_source` | VARCHAR(64) | Y |  |
| `edition` | VARCHAR(128) | Y |  |
| `install_path` | TEXT | Y |  |
| `exe_path` | TEXT | Y |  |
| `install_source` | VARCHAR(32) | Y |  |
| `status` | VARCHAR(32) | Y |  |
| `pid` | INTEGER | Y |  |
| `run_user` | VARCHAR(255) | Y |  |
| `service_name` | VARCHAR(255) | Y |  |
| `ports` | JSON | Y |  |
| `config_path` | TEXT | Y |  |
| `config_summary` | JSON | Y |  |
| `refs` | JSON | Y |  |
| `install_date` | VARCHAR(32) | Y |  |
| `detection_methods` | JSON | Y |  |
| `first_seen_at` | DATETIME | N |  |
| `last_seen_at` | DATETIME | N |  |

### `database_instances`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `instance_key` | VARCHAR(512) | N |  |
| `product` | VARCHAR(64) | N | INDEX |
| `display_name` | VARCHAR(128) | Y |  |
| `vendor` | VARCHAR(128) | Y |  |
| `version` | VARCHAR(128) | Y |  |
| `version_source` | VARCHAR(64) | Y |  |
| `edition` | VARCHAR(128) | Y |  |
| `instance_name` | VARCHAR(128) | Y |  |
| `sid` | VARCHAR(128) | Y |  |
| `port` | INTEGER | Y |  |
| `ports` | JSON | Y |  |
| `status` | VARCHAR(32) | Y |  |
| `pid` | INTEGER | Y |  |
| `run_user` | VARCHAR(255) | Y |  |
| `install_path` | TEXT | Y |  |
| `exe_path` | TEXT | Y |  |
| `install_source` | VARCHAR(32) | Y |  |
| `config_path` | TEXT | Y |  |
| `data_path` | TEXT | Y |  |
| `listener_info` | JSON | Y |  |
| `service_name` | VARCHAR(255) | Y |  |
| `patch_info` | TEXT | Y |  |
| `detection_methods` | JSON | Y |  |
| `first_seen_at` | DATETIME | N |  |
| `last_seen_at` | DATETIME | N |  |

## 수집 이력 · 변경 이력

수집 1회 = collection_runs 1행. 원본 payload는 collection_snapshots에 서버당 최근 N개 보관(SHA-256 포함).

### `collection_runs`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `agent_id` | BIGINT | Y | FK → `agents.id` (SET NULL), INDEX |
| `server_id` | BIGINT | Y | FK → `servers.id` (CASCADE), INDEX |
| `received_at` | DATETIME | N | INDEX |
| `collected_at` | DATETIME | Y |  |
| `duration_ms` | INTEGER | Y |  |
| `status` | VARCHAR(16) | N |  |
| `payload_sha256` | VARCHAR(64) | Y |  |
| `payload_bytes` | INTEGER | Y |  |
| `integrity_verified` | BOOLEAN | N | 기본값 `False` |
| `agent_version` | VARCHAR(32) | Y |  |
| `section_counts` | JSON | Y |  |
| `errors` | JSON | Y |  |
| `changes_count` | INTEGER | N | 기본값 `0` |
| `is_baseline` | BOOLEAN | N | 기본값 `False` |
| `data_source` | VARCHAR(16) | N | 기본값 `agent` |

### `collection_snapshots`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `run_id` | BIGINT | N | FK → `collection_runs.id` (CASCADE), UNIQUE |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `created_at` | DATETIME | N |  |
| `payload_gz` | BLOB | N |  |

### `asset_changes`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `run_id` | BIGINT | Y | FK → `collection_runs.id` (SET NULL), INDEX |
| `detected_at` | DATETIME | N | INDEX |
| `category` | VARCHAR(32) | N | INDEX |
| `change_type` | VARCHAR(16) | N |  |
| `item` | VARCHAR(512) | N |  |
| `field` | VARCHAR(64) | Y |  |
| `old_value` | TEXT | Y |  |
| `new_value` | TEXT | Y |  |

## 토폴로지

서버 간 연결(confidence = confirmed: 실제 소켓 관측 / inferred: 설정 파일 기반)과 Agent가 없는 미등록 호스트.

### `topology_links`

Directed connection client(source) -> service(target).  confidence = ``confirmed`` when an agent observed the live socket, ``inferred`` when only derived from configuration files.

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `link_key` | VARCHAR(255) | N | UNIQUE |
| `source_server_id` | BIGINT | Y | FK → `servers.id` (CASCADE), INDEX |
| `source_ip` | VARCHAR(64) | Y |  |
| `target_server_id` | BIGINT | Y | FK → `servers.id` (CASCADE), INDEX |
| `target_ip` | VARCHAR(64) | Y |  |
| `target_host` | VARCHAR(255) | Y |  |
| `target_port` | INTEGER | Y |  |
| `protocol` | VARCHAR(8) | N | 기본값 `tcp` |
| `confidence` | VARCHAR(16) | N | INDEX |
| `evidence_type` | VARCHAR(16) | N |  |
| `evidence` | TEXT | Y |  |
| `source_component` | VARCHAR(128) | Y |  |
| `target_component` | VARCHAR(128) | Y |  |
| `observer_server_id` | INTEGER | Y |  |
| `first_seen_at` | DATETIME | N |  |
| `last_seen_at` | DATETIME | N | INDEX |
| `data_source` | VARCHAR(16) | N | 기본값 `agent` |

### `discovered_hosts`

Hosts seen on the network / cloud API that have no agent (unregistered assets).

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `ip` | VARCHAR(64) | N | UNIQUE |
| `hostname` | VARCHAR(255) | Y |  |
| `environment_id` | BIGINT | Y | FK → `environments.id` (SET NULL) |
| `subnet_id` | BIGINT | Y | FK → `subnets.id` (SET NULL) |
| `source` | VARCHAR(32) | N |  |
| `evidence` | JSON | Y |  |
| `status` | VARCHAR(16) | N | 기본값 `unmanaged` |
| `first_seen_at` | DATETIME | N |  |
| `last_seen_at` | DATETIME | N |  |
| `data_source` | VARCHAR(16) | N | 기본값 `agent` |

## 취약점 · EOL

제품↔CPE 매핑, CVE/CVSS(NVD), 영향 버전 범위, CISA KEV, KISA·벤더 권고, 자산별 진단 결과와 조치 이력, EOL, 동기화 이력.

### `product_catalog`

Maps inventory product keys to CPE identifiers and EOL feeds.

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `kind` | VARCHAR(16) | N |  |
| `product_key` | VARCHAR(64) | N | UNIQUE |
| `display_name` | VARCHAR(128) | N |  |
| `aliases` | JSON | Y |  |
| `cpe_part` | VARCHAR(1) | Y |  |
| `cpe_vendor` | VARCHAR(128) | Y |  |
| `cpe_product` | VARCHAR(128) | Y |  |
| `cpe_alt` | JSON | Y |  |
| `cpe_version_tag` | VARCHAR(32) | Y |  |
| `eol_slug` | VARCHAR(64) | Y |  |
| `nvd_sync` | BOOLEAN | N | 기본값 `True` |
| `note` | TEXT | Y |  |
| `is_builtin` | BOOLEAN | N | 기본값 `True` |
| `last_synced_at` | DATETIME | Y |  |
| `last_sync_total` | INTEGER | Y |  |

### `vulnerabilities`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `cve_id` | VARCHAR(32) | N | UNIQUE, INDEX |
| `title` | TEXT | Y |  |
| `description` | TEXT | Y |  |
| `cvss_version` | VARCHAR(8) | Y |  |
| `cvss_score` | FLOAT | Y | INDEX |
| `cvss_vector` | VARCHAR(255) | Y |  |
| `severity` | VARCHAR(16) | N | INDEX, 기본값 `None` |
| `attack_vector` | VARCHAR(32) | Y |  |
| `attack_complexity` | VARCHAR(32) | Y |  |
| `privileges_required` | VARCHAR(32) | Y |  |
| `user_interaction` | VARCHAR(32) | Y |  |
| `cwe_ids` | JSON | Y |  |
| `refs` | JSON | Y |  |
| `published_at` | DATETIME | Y |  |
| `modified_at` | DATETIME | Y |  |
| `vuln_status` | VARCHAR(32) | Y |  |
| `is_kev` | BOOLEAN | N | INDEX, 기본값 `False` |
| `source` | VARCHAR(16) | N | 기본값 `nvd` |
| `fetched_at` | DATETIME | N |  |

### `vulnerability_affects`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `vulnerability_id` | BIGINT | N | FK → `vulnerabilities.id` (CASCADE), INDEX |
| `cpe_part` | VARCHAR(1) | Y |  |
| `cpe_vendor` | VARCHAR(128) | N |  |
| `cpe_product` | VARCHAR(128) | N |  |
| `version_exact` | VARCHAR(128) | Y |  |
| `version_update` | VARCHAR(64) | Y |  |
| `version_start_incl` | VARCHAR(128) | Y |  |
| `version_start_excl` | VARCHAR(128) | Y |  |
| `version_end_incl` | VARCHAR(128) | Y |  |
| `version_end_excl` | VARCHAR(128) | Y |  |
| `criteria` | VARCHAR(512) | Y |  |
| `conditional` | BOOLEAN | N | 기본값 `False` |
| `condition_note` | TEXT | Y |  |

복합 제약/인덱스: `INDEX ix_affect_vendor_product(cpe_vendor, cpe_product)`

### `kev_entries`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `cve_id` | VARCHAR(32) | N | PK |
| `vendor` | VARCHAR(255) | Y |  |
| `product` | VARCHAR(255) | Y |  |
| `name` | TEXT | Y |  |
| `date_added` | VARCHAR(16) | Y |  |
| `due_date` | VARCHAR(16) | Y |  |
| `required_action` | TEXT | Y |  |
| `ransomware_use` | VARCHAR(32) | Y |  |
| `notes` | TEXT | Y |  |

### `advisories`

Security notices (KISA 보호나라, vendor advisories, manual uploads).

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `source` | VARCHAR(32) | N | INDEX |
| `advisory_id` | VARCHAR(128) | N |  |
| `title` | TEXT | N |  |
| `url` | TEXT | Y |  |
| `published_at` | DATETIME | Y | INDEX |
| `summary` | TEXT | Y |  |
| `cve_ids` | JSON | Y |  |
| `detail_fetched` | BOOLEAN | N | 기본값 `False` |
| `keyword_products` | JSON | Y |  |
| `affected_server_count` | INTEGER | N | 기본값 `0` |
| `fetched_at` | DATETIME | N |  |

복합 제약/인덱스: `UNIQUE(source, advisory_id)`

### `asset_findings`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `vulnerability_id` | BIGINT | N | FK → `vulnerabilities.id` (CASCADE), INDEX |
| `component_type` | VARCHAR(16) | N |  |
| `component_key` | VARCHAR(255) | N |  |
| `component_name` | VARCHAR(255) | Y |  |
| `component_version` | VARCHAR(255) | Y |  |
| `match_status` | VARCHAR(16) | N | INDEX |
| `match_reason` | TEXT | Y |  |
| `affected_range` | VARCHAR(255) | Y |  |
| `fixed_version` | VARCHAR(128) | Y |  |
| `status` | VARCHAR(24) | N | INDEX, 기본값 `open` |
| `assignee` | VARCHAR(128) | Y |  |
| `due_date` | VARCHAR(16) | Y |  |
| `resolved_at` | DATETIME | Y |  |
| `note` | TEXT | Y |  |
| `is_present` | BOOLEAN | N | 기본값 `True` |
| `first_detected_at` | DATETIME | N |  |
| `last_detected_at` | DATETIME | N |  |
| `data_source` | VARCHAR(16) | N | 기본값 `agent` |

복합 제약/인덱스: `UNIQUE(server_id, vulnerability_id, component_key)`

### `finding_history`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `finding_id` | BIGINT | N | FK → `asset_findings.id` (CASCADE), INDEX |
| `ts` | DATETIME | N |  |
| `actor` | VARCHAR(64) | Y |  |
| `from_status` | VARCHAR(24) | Y |  |
| `to_status` | VARCHAR(24) | Y |  |
| `assignee` | VARCHAR(128) | Y |  |
| `note` | TEXT | Y |  |

### `eol_cycles`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `slug` | VARCHAR(64) | N | INDEX |
| `cycle` | VARCHAR(64) | N |  |
| `release_date` | VARCHAR(16) | Y |  |
| `eol` | VARCHAR(16) | Y |  |
| `support` | VARCHAR(16) | Y |  |
| `extended_support` | VARCHAR(16) | Y |  |
| `latest` | VARCHAR(64) | Y |  |
| `lts` | VARCHAR(16) | Y |  |
| `fetched_at` | DATETIME | N |  |

복합 제약/인덱스: `UNIQUE(slug, cycle)`

### `eol_findings`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `server_id` | BIGINT | N | FK → `servers.id` (CASCADE), INDEX |
| `component_type` | VARCHAR(16) | N |  |
| `component_key` | VARCHAR(255) | N |  |
| `product` | VARCHAR(128) | N |  |
| `version` | VARCHAR(255) | Y |  |
| `slug` | VARCHAR(64) | Y |  |
| `cycle` | VARCHAR(64) | Y |  |
| `eol_date` | VARCHAR(16) | Y |  |
| `latest` | VARCHAR(64) | Y |  |
| `status` | VARCHAR(16) | N | INDEX |
| `evaluated_at` | DATETIME | N |  |
| `data_source` | VARCHAR(16) | N | 기본값 `agent` |

복합 제약/인덱스: `UNIQUE(server_id, component_key)`

### `sync_runs`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `source` | VARCHAR(32) | N | INDEX |
| `started_at` | DATETIME | N | INDEX |
| `finished_at` | DATETIME | Y |  |
| `status` | VARCHAR(16) | N | 기본값 `running` |
| `items_fetched` | INTEGER | N | 기본값 `0` |
| `items_changed` | INTEGER | N | 기본값 `0` |
| `message` | TEXT | Y |  |
| `triggered_by` | VARCHAR(64) | Y |  |

## 클라우드 API

클라우드 계정(자격증명은 저장하지 않음)과 읽기 전용 API로 수집한 리소스.

### `cloud_accounts`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `name` | VARCHAR(128) | N | UNIQUE |
| `provider` | VARCHAR(32) | N |  |
| `auth_mode` | VARCHAR(16) | N | 기본값 `default` |
| `profile_name` | VARCHAR(128) | Y |  |
| `regions` | JSON | Y |  |
| `enabled` | BOOLEAN | N | 기본값 `True` |
| `last_sync_at` | DATETIME | Y |  |
| `last_status` | TEXT | Y |  |
| `created_at` | DATETIME | N |  |

### `cloud_resources`

| 컬럼 | 타입 | NULL | 키 / 기본값 |
|---|---|---|---|
| `id` | BIGINT | N | PK |
| `account_id` | BIGINT | N | FK → `cloud_accounts.id` (CASCADE), INDEX |
| `resource_type` | VARCHAR(32) | N | INDEX |
| `resource_id` | VARCHAR(255) | N |  |
| `name` | VARCHAR(255) | Y |  |
| `region` | VARCHAR(64) | Y |  |
| `vpc_id` | VARCHAR(128) | Y |  |
| `environment_id` | BIGINT | Y | FK → `environments.id` (SET NULL) |
| `summary` | TEXT | Y |  |
| `data` | JSON | Y |  |
| `last_seen_at` | DATETIME | N |  |

복합 제약/인덱스: `UNIQUE(account_id, resource_type, resource_id)`

