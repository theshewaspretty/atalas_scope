# 화면 설계

## 공통 레이아웃

- 다크 네이비/블루 톤의 엔터프라이즈 UI. 좌측 고정 사이드바 + 상단 요약 바 + 본문.
- **상단 요약 바**: 서버 수, Agent 오프라인, Critical, High, 미조치 취약점(각각 클릭 시 해당 목록). 샘플 데이터가 있으면 `샘플 데이터 N대 포함` 배지가 항상 표시됩니다.
- **위험도 색상**: Critical 빨강, High 주황, Medium 노랑, Low 초록, None 회색. `추가 확인 필요`는 보라.
- **SAMPLE 태그**: 샘플 데이터 행/노드에는 어디서나 `SAMPLE` 표시.
- 반응형: 1024px 미만에서는 사이드바가 접히고, 표는 가로 스크롤.

## 메뉴 구조와 경로

| 메뉴 | 화면 | 경로 |
|---|---|---|
| Dashboard | 통합 현황 | `/` |
| Asset Management | 전체 서버 / Windows / Linux | `/tables/servers[?f_os_family=…]` |
| | OS 상세, 하드웨어, 디스크·파일시스템 | `/tables/os_details`, `/tables/hardware`, `/tables/filesystems` |
| | 네트워크, 포트, 프로세스, 서비스 | `/tables/interfaces`, `/tables/ports`, `/tables/processes`, `/tables/services` |
| | 설치 소프트웨어, 패키지, 계정·그룹 | `/tables/software`, `/tables/packages`, `/tables/accounts` |
| | Middleware, Database, EOL 관리 | `/tables/middleware`, `/tables/databases`, `/tables/eol` |
| | 서버 상세 | `/servers/:id?tab=…` |
| Infrastructure Topology | 통합 토폴로지, 서버 간 연결 | `/topology`, `/tables/topology_links` |
| Vulnerability Management | 전체 취약점, CVE, CVSS 위험도별 | `/tables/findings`, `/tables/cves`, `/vulns/cvss` |
| | KISA 보안공지, 취약 자산, 조치 현황 | `/tables/advisories`, `/tables/vulnerable_assets`, `/vulns/remediation` |
| | CVE 상세 | `/vulns/cve/:cveId` |
| | 피드 동기화 · 제품 매핑 | `/vulns/ops` |
| Agent Management | Agent 관리, 미등록 서버 | `/agents`, `/tables/discovered_hosts` |
| Collection History | 수집 이력, 자산 변경 이력 | `/tables/collection_runs`, `/tables/asset_changes` |
| Reports | 리포트 | `/reports` |
| System Settings (admin) | 사용자·환경·정책·클라우드·감사 로그·샘플·시스템 | `/settings?tab=…` |

## 화면별 설계

### Dashboard (`/`)
- 통계 카드(모두 클릭 → 필터가 적용된 목록): 전체/온프레미스/클라우드/Windows/Linux 서버, 신규 서버(7일), Agent 설치/정상/비정상, Agent 미설치 서버, 미등록 호스트, 최근 변경, 전체/Critical/High/미조치 취약점, KEV, 추가 확인 필요.
- 환경(On-Prem / VPC)별 표: 서버 수, Windows/Linux, 미조치·Critical·High 취약점.
- 차트: 환경별 서버·취약점, 위험도 분포, 미들웨어/DB 종류별 수량, OS 분포.
- 최근 자산 변경, EOL 현황, 피드 동기화 상태.
- `실제 수집 데이터만 보기` 토글(샘플 제외).

### 통합 테이블 (`/tables/:tableId`)
하나의 컴포넌트(`DataTable`)가 모든 목록을 처리합니다.
- 검색(Enter), 컬럼별 필터(선택형/텍스트), 조건 칩(`≠`, `최근 N일` 등), 정렬, 페이지 크기·이동, 컬럼 표시 선택, Excel 다운로드(현재 필터 그대로).
- 필터/정렬/페이지 상태는 URL 쿼리에 저장되어 공유·뒤로가기가 가능합니다.
- 호스트명 클릭 → 서버 상세, CVE ID 클릭 → CVE 상세.

### 서버 상세 (`/servers/:id`)
- 헤더: 호스트명, FQDN, IP, 환경/서브넷, 마지막 수집, 환경 변경(운영자), 토폴로지에서 보기.
- 요약 카드: OS, CPU, 메모리, 디스크, Agent 상태, Critical/High, 가동 시간.
- 탭: 개요 · 네트워크(NIC/라우팅/DNS/포트/연결) · 프로세스 · 서비스 · 소프트웨어·패키지 · 미들웨어 · DB · 계정·그룹 · 취약점 · 연결 · 변경 이력 · 수집 이력.

### Infrastructure Topology (`/topology`)
- 환경 박스(On-Prem 파랑 / Cloud 보라) → 서브넷 박스 → 서버 노드. 서버 노드에 Agent 상태 점, 역할(WEB/WAS/DB…), OS, 미들웨어/DB 칩, 취약점 수(C/H/?), EOL 표시.
- 서버가 없는 환경도 빈 박스로 항상 표시됩니다.
- 연결선: **확인된 연결 = 하늘색 실선**, **추정된 연결 = 주황 점선**. 선 위에 포트 표시. 범례가 항상 상단에 보입니다.
- 미등록 호스트: 주황 점선 노드.
- 필터: 검색, 환경 on/off, OS, 역할, 취약 서버만, Agent 이상만, 확인/추정 연결, 미등록 호스트, 샘플 포함.
- 확대/축소/이동/미니맵. 서버 클릭 → 우측 패널(요약, 취약점, 미들웨어/DB, 연결 근거) → `상세 인벤토리 보기`. 더블클릭 → 서버 상세. 연결선 클릭 → 근거(evidence) 표시.

### 취약점
- 전체 취약점 / CVSS 위험도별 / 조치 현황: 진단 결과 표 + 일괄 조치(상태, 담당자, 기한, 메모). 위험 수용·오탐은 사유 필수.
- 행 클릭 → 취약점 상세 모달: 설명, CVSS 벡터, 공격 조건, 판정 근거, 영향 범위, 수정 버전, 권고문 링크, 조치 이력.
- CVE 상세: CVE 정보, KEV, 권고문, 영향받는 서버 목록, NVD 영향 제품·버전.
- 피드 동기화 · 제품 매핑: 소스별 최근 결과/수동 실행, 수동 업로드, 매칭 커버리지, 제품↔CPE/EOL 매핑 편집.

### Agent Management (`/agents`)
- Agent 목록(상태, 버전, 수집 주기, 최근 통신/수집, 오류) + 수집 주기 변경 + 인증 폐기.
- 등록 토큰: 발급(환경, 유효 시간, 최대 사용 횟수) → 원문 1회 표시 + OS별 설치 명령 안내 → 폐기.

### Reports (`/reports`)
- 10종 리포트 카드, 각 Excel / PDF 다운로드, `실제 수집 데이터만` 옵션.

### System Settings (`/settings`)
- 사용자·권한, 환경·서브넷, 동기화 주기·매칭 정책, 클라우드 API 연동, 감사 로그, 샘플 데이터 적재/삭제, 시스템 정보.

## 권한별 화면

| 기능 | viewer | operator | admin |
|---|---|---|---|
| 조회, Excel/리포트 다운로드 | O | O | O |
| 취약점 조치, 동기화 실행, 수동 업로드, 서버 환경 변경, 수집 주기 변경, 원본 스냅샷 조회 | | O | O |
| 사용자/환경/설정/제품 매핑 관리, 등록 토큰 발급, Agent 폐기, 서버 삭제, 감사 로그, 샘플 데이터 | | | O |
