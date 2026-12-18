# API 명세

> 이 문서는 `python scripts/gen_docs.py`가 FastAPI 라우트에서 생성합니다. 요청/응답 스키마 전체는 실행 중인 서버의 `/docs`(Swagger UI) · `/openapi.json`에서 확인합니다.

## 인증

- **웹/운영 API** (`/api/v1/*`): `POST /api/v1/auth/login` → `access_token`(JWT HS256) → `Authorization: Bearer <token>`.
  역할은 `admin` ⊃ `operator` ⊃ `viewer`. 아래 표의 "권한"은 필요한 최소 역할입니다.
- **Agent API** (`/api/agent/v1/*`): 등록(`/enroll`)만 등록 토큰으로 호출하고, 이후 모든 요청은 Agent별 비밀키로 서명합니다.

```text
X-Agent-Id:        <agent_id (UUID)>
X-Agent-Timestamp: <unix seconds>            # 서버 시각과 ±300초 이내
X-Agent-Nonce:     <1회용 난수>               # 재전송(replay) 차단
X-Agent-Signature: hex(HMAC-SHA256(secret, METHOD \n PATH \n TIMESTAMP \n NONCE \n SHA256(body)))
```

  본문은 gzip 가능(`Content-Encoding: gzip`)하며 서명은 전송되는 원본 바이트 기준입니다. 서버는 수신 본문의 SHA-256을 `collection_runs.payload_sha256`에 기록합니다(무결성 검증). 서버는 Agent에 명령을 내려보내지 않으며, 응답에는 수집/heartbeat 주기만 포함됩니다.

## 통합 테이블 API

모든 목록 화면은 하나의 엔진을 사용합니다: `GET /api/v1/tables/{table_id}` · `/meta` · `/export`(Excel).

| 파라미터 | 의미 |
|---|---|
| `q` | 검색 대상 컬럼 전체에 대한 부분 일치 검색 |
| `f_<컬럼>=a,b` | 값 일치(쉼표 = OR) |
| `f_<컬럼>__gte` `__lte` `__gt` `__lt` `__ne` | 비교 |
| `f_<컬럼>__days=N` | 최근 N일 이내 |
| `f_<컬럼>__null=true|false` | NULL 여부 |
| `sort`, `order=asc|desc` | 정렬 |
| `page`, `page_size`(최대 500) | 페이지 |

| table_id | 제목 | 최소 권한 |
|---|---|---|
| `servers` | 전체 서버 | viewer |
| `os_details` | OS 상세 | viewer |
| `hardware` | 하드웨어 | viewer |
| `disks` | 디스크 | viewer |
| `filesystems` | 파일시스템 | viewer |
| `interfaces` | 네트워크 인터페이스 | viewer |
| `routes` | 라우팅 | viewer |
| `ports` | Listening 포트 | viewer |
| `connections` | 네트워크 연결 | viewer |
| `processes` | 프로세스 | viewer |
| `services` | 서비스 | viewer |
| `packages` | 패키지 | viewer |
| `software` | 설치 소프트웨어 | viewer |
| `accounts` | 로컬 계정/그룹 | viewer |
| `middleware` | 미들웨어 | viewer |
| `databases` | 데이터베이스 | viewer |
| `agents` | Agent 관리 | viewer |
| `collection_runs` | 수집 이력 | viewer |
| `asset_changes` | 자산 변경 이력 | viewer |
| `discovered_hosts` | 미등록 서버 | viewer |
| `topology_links` | 연결 관계 | viewer |
| `findings` | 취약점 진단 결과 | viewer |
| `cves` | CVE 목록 | viewer |
| `advisories` | 보안 공지 | viewer |
| `vulnerable_assets` | 취약 자산 | viewer |
| `eol` | 소프트웨어 EOL | viewer |
| `sync_runs` | 동기화 이력 | viewer |
| `audit_logs` | 감사 로그 | admin |
| `users` | 사용자 | admin |
| `cloud_resources` | 클라우드 리소스 | viewer |

## 로그인 · 계정

| Method | Path | 권한 | 설명 |
|---|---|---|---|
| POST | `/api/v1/auth/change-password` | 로그인 사용자 | change password |
| POST | `/api/v1/auth/login` | 없음 | login |
| GET | `/api/v1/auth/me` | 로그인 사용자 | me |

## Agent 수집 채널

| Method | Path | 권한 | 설명 |
|---|---|---|---|
| GET | `/api/agent/v1/config` | Agent (HMAC 서명) | config |
| POST | `/api/agent/v1/enroll` | 등록 토큰 | enroll |
| POST | `/api/agent/v1/heartbeat` | Agent (HMAC 서명) | heartbeat |
| POST | `/api/agent/v1/inventory` | Agent (HMAC 서명) | inventory |

## 인벤토리 · 대시보드 · 토폴로지

| Method | Path | 권한 | 설명 |
|---|---|---|---|
| GET | `/api/v1/dashboard/summary` | viewer | dashboard summary |
| PATCH | `/api/v1/discovered-hosts/{host_id}` | operator | patch host |
| GET | `/api/v1/environments` | viewer | environments |
| DELETE | `/api/v1/servers/{server_id}` | admin | Removes a decommissioned server with its inventory and history. Bound agents are revoked. |
| GET | `/api/v1/servers/{server_id}` | viewer | server detail |
| PATCH | `/api/v1/servers/{server_id}` | operator | Manual placement of a server (environment / subnet). Collected attributes are never edited by hand. |
| GET | `/api/v1/snapshots/{run_id}` | operator | Raw payload of one collection run (as received; secrets already masked by the agent). |
| GET | `/api/v1/tables` | viewer | list tables |
| GET | `/api/v1/tables/{table_id}` | viewer | table rows |
| GET | `/api/v1/tables/{table_id}/export` | viewer | table export |
| GET | `/api/v1/tables/{table_id}/meta` | viewer | table meta |
| GET | `/api/v1/topology` | viewer | topology |

## 취약점 관리

| Method | Path | 권한 | 설명 |
|---|---|---|---|
| GET | `/api/v1/vulns/catalog` | viewer | catalog list |
| POST | `/api/v1/vulns/catalog` | admin | catalog create |
| DELETE | `/api/v1/vulns/catalog/{entry_id}` | admin | catalog delete |
| PUT | `/api/v1/vulns/catalog/{entry_id}` | admin | catalog update |
| GET | `/api/v1/vulns/coverage` | viewer | match coverage |
| GET | `/api/v1/vulns/cves/{cve_id}` | viewer | cve detail |
| POST | `/api/v1/vulns/findings/bulk` | operator | bulk patch |
| GET | `/api/v1/vulns/findings/{finding_id}` | viewer | finding detail |
| PATCH | `/api/v1/vulns/findings/{finding_id}` | operator | patch finding |
| POST | `/api/v1/vulns/import` | operator | Manual upload for sites without outbound API access (NVD JSON, CVE CSV, advisory CSV). |
| GET | `/api/v1/vulns/sync/status` | viewer | sync status |
| POST | `/api/v1/vulns/sync/{source}` | operator | trigger sync |

## 관리(사용자·환경·Agent·클라우드·리포트)

| Method | Path | 권한 | 설명 |
|---|---|---|---|
| POST | `/api/v1/admin/environments` | admin | create env |
| DELETE | `/api/v1/admin/environments/{env_id}` | admin | delete env |
| PUT | `/api/v1/admin/environments/{env_id}` | admin | update env |
| DELETE | `/api/v1/admin/sample-data` | admin | sample clear |
| POST | `/api/v1/admin/sample-data` | admin | Loads test fixtures. Every row is tagged data_source='sample' and labelled SAMPLE in the UI. |
| GET | `/api/v1/admin/settings` | admin | read settings |
| PUT | `/api/v1/admin/settings` | admin | write settings |
| POST | `/api/v1/admin/subnets` | admin | create subnet |
| DELETE | `/api/v1/admin/subnets/{subnet_id}` | admin | delete subnet |
| PUT | `/api/v1/admin/subnets/{subnet_id}` | admin | update subnet |
| POST | `/api/v1/admin/users` | admin | create user |
| DELETE | `/api/v1/admin/users/{user_id}` | admin | delete user |
| PATCH | `/api/v1/admin/users/{user_id}` | admin | update user |
| GET | `/api/v1/agents/tokens` | operator | list tokens |
| POST | `/api/v1/agents/tokens` | admin | create token |
| DELETE | `/api/v1/agents/tokens/{token_id}` | admin | revoke token |
| PATCH | `/api/v1/agents/{agent_id}` | operator | patch agent |
| POST | `/api/v1/agents/{agent_id}/revoke` | admin | Revokes the agent credential. Its requests are rejected from now on; collected inventory is kept. |
| GET | `/api/v1/cloud/accounts` | operator | list accounts |
| POST | `/api/v1/cloud/accounts` | admin | create account |
| DELETE | `/api/v1/cloud/accounts/{account_id}` | admin | delete account |
| POST | `/api/v1/cloud/accounts/{account_id}/sync` | admin | sync cloud |
| GET | `/api/v1/reports` | viewer | report list |
| GET | `/api/v1/reports/{report_id}/download` | viewer | report download |
| GET | `/api/v1/system/info` | viewer | system info |

## 상태 확인

| Method | Path | 권한 | 설명 |
|---|---|---|---|
| GET | `/api/health` | 없음 | health |

