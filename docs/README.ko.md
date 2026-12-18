# Infra Inventory (한국어 가이드)

온프레미스·멀티 클라우드(VPC) 서버의 자산을 Agent로 수집해 웹에서 관리하고(CMDB + ITAM),
CVE / CVSS / CISA KEV / KISA 보호나라 / EOL과 연결해 취약점을 진단·조치하는 플랫폼입니다.

**화면·데모 GIF·Docker 빠른 시작은 영문 README를 보세요:** [../README.md](../README.md)

- 中文: [README.zh.md](README.zh.md)
- 보안: [../SECURITY.md](../SECURITY.md) · 기여: [../CONTRIBUTING.md](../CONTRIBUTING.md) · Agent: [../agent/install/README.md](../agent/install/README.md)

### Docker로 바로 실행 (권장)

```bash
export POSTGRES_PASSWORD='강한비밀번호'
docker compose up --build -d
# http://127.0.0.1:8000
docker compose exec app cat /app/backend/data/initial_admin_password.txt
```

---

## 공개 GitHub에 올릴 때 (비밀 정보)

이 저장소는 **공개**를 전제로 합니다. 아래는 **절대 커밋하지 마세요** (`.gitignore`에 포함됨).

| 항목 | 위치 |
|---|---|
| DB 파일 | `backend/data/*.db*` |
| JWT·암호화 키 | `backend/data/secret.key`, `encryption.key` 또는 환경변수 |
| 초기 관리자 비밀번호 파일 | `backend/data/initial_admin_password.txt` |
| 백엔드 설정 | `backend/.env` (`backend/.env.example`만 공개) |
| Agent 자격증명 | `agent.json`, 등록 토큰 `iit_…` |
| 클라우드/NVD API 키, TLS 개인키 | 비밀 관리 도구 / 로컬만 |

배포 머신에서는 항상:

```bash
cp backend/.env.example backend/.env
# .env 만 로컬에서 수정
```

---

## 구성

```text
infra_inventory/
├─ environment.yml     conda (Python 3.11)
├─ backend/            FastAPI (API, 수집, 매칭, 스케줄러, 리포트)
├─ agent/              수집 Agent + install/ (원클릭 설치)
├─ frontend/           React UI
├─ scripts/            실행 스크립트
└─ docs/               설계·다국어 문서
```

**Agent 포트 개념 (중요)**

- Agent는 클라이언트에서 **인바운드 포트를 열지 않습니다**.
- 설치 시 지정하는 포트는 **중앙 서버의 HTTPS(또는 시험용 HTTP) 포트**입니다.
- 클라이언트 방화벽: 서버 호스트:포트로 **아웃바운드 허용**.
- 서버 방화벽: HTTPS **인바운드 허용** (예: 443, 8443).

---

## 1. 서버(플랫폼) 설치

### 준비물

- Conda (Python 3.11)
- Node.js 18 이상 (20 권장)
- (운영) PostgreSQL, TLS 리버스 프록시

### 설치

```bash
git clone https://github.com/<YOUR_ORG>/infra-inventory.git
cd infra-inventory
conda env create -f environment.yml
conda activate infra_inventory

cd frontend && npm install && npm run build && cd ..
cp backend/.env.example backend/.env
```

### 실행

**Windows**

```powershell
conda activate infra_inventory
.\scripts\run_backend.ps1                      # http://127.0.0.1:8000
.\scripts\run_backend.ps1 -BindHost 0.0.0.0 -Port 8000
```

**Linux**

```bash
conda activate infra_inventory
./scripts/run_backend.sh
# BIND_HOST=0.0.0.0 PORT=8443 ./scripts/run_backend.sh
```

브라우저: `http://127.0.0.1:8000`

- 계정: `admin`
- 최초 비밀번호: `backend/data/initial_admin_password.txt` (로그인 후 변경·파일 삭제)
- API: `/docs`

### 주요 환경변수 (`backend/.env`)

| 변수 | 설명 |
|---|---|
| `INFRA_DATABASE_URL` | 기본 SQLite. 운영은 PostgreSQL |
| `INFRA_SECRET_KEY` / `INFRA_ENCRYPTION_KEY` | 비우면 자동 생성 → **백업 필수** |
| `INFRA_REQUIRE_HTTPS_FOR_AGENTS` | 운영에서는 `true` |
| `INFRA_NVD_API_KEY` | NVD 동기화 속도 |
| `INFRA_CA_BUNDLE` | 사내 TLS 검사 시 루트 CA PEM |

PostgreSQL 예시:

```bash
export POSTGRES_PASSWORD='강한비밀번호'
docker compose up -d
# INFRA_DATABASE_URL=postgresql+psycopg://infra:...@127.0.0.1:5432/infra_inventory
```

---

## 2. 운영 체크리스트

- [ ] 관리자 비밀번호 변경, `initial_admin_password.txt` 삭제
- [ ] TLS 구성 + `INFRA_REQUIRE_HTTPS_FOR_AGENTS=true`
- [ ] PostgreSQL + 백업, DB 포트 외부 미노출
- [ ] 키 백업/시크릿 매니저 주입
- [ ] NVD API 키
- [ ] 샘플 데이터 삭제
- [ ] GitHub에는 코드만 — `backend/data`, `.env` 업로드 금지

---

## 3. Agent 설치 (수집 대상: Windows / Linux)

### 3.1 등록 토큰 발급

웹 → **Agent Management → 등록 토큰 · 설치 안내 → 토큰 발급**  
토큰(`iit_…`)은 **한 번만** 표시됩니다. 환경(On-Prem/VPC)을 지정하면 그 토큰으로 등록한 서버가 해당 환경에 배치됩니다.

### 3.2 Windows — 바이너리만 (Python 불필요)

대상에 `InfraAgent.exe` + `install.ps1`만 복사 (예: `C:\Users\server\Desktop\win`).  
**관리자 PowerShell**에서 실행 (일반 `cmd` 아님):

```powershell
cd C:\Users\server\Desktop\win

# 실행 정책이 막히면 이 세션에서 한 번만:
Set-ExecutionPolicy -Scope Process Bypass

# 1) 등록 + 시작 작업 ( %ProgramData%\InfraAgent\agent.json 생성 )
#    -Server / -Port = 중앙 서버
#    -Token = 웹 Agent Management → 토큰 발급 (iit_...)
#    HTTP 서버면 -Http 필수
.\install.ps1 -Server inventory.example.com -Port 8000 -Token 'iit_...' -Http

# HTTPS 운영 예 ( -Http 없음 ):
# .\install.ps1 -Server inventory.example.com -Port 443 -Token 'iit_...'

# 2) 설치/등록이 끝난 뒤에만:
.\InfraAgent.exe status
.\InfraAgent.exe run-once
```

`install.ps1` 전에 `status`를 실행하면 “설정 파일이 없습니다”가 나옵니다. 정상입니다 — 먼저 등록하세요.

EXE 빌드(빌드 PC에서만): `.\agent\install\build_windows_exe.ps1`

### 3.3 Linux — 원클릭

```bash
sudo ./agent/install/install.sh --server inventory.example.com --port 8443 --token 'iit_...'
```

systemd 유닛 `infra-agent.service`를 등록·시작합니다.

```bash
systemctl status infra-agent
journalctl -u infra-agent -f
```

### 3.4 Python CLI (공통)

```bash
export INFRA_AGENT_TOKEN='iit_...'
python3 -m infra_agent install --server inventory.example.com --port 8443
unset INFRA_AGENT_TOKEN

python3 -m infra_agent status
python3 -m infra_agent run-once
python3 -m infra_agent service status|stop|uninstall
python3 -m infra_agent collect -o out.json   # 전송 없이 내용 검토
```

| OS | 설정 파일 |
|---|---|
| Windows | `%ProgramData%\InfraAgent\agent.json` |
| Linux root | `/etc/infra-agent/agent.json` |
| Linux 사용자 | `~/.config/infra-agent/agent.json` |

사설 CA: `--ca-file ca.pem` / `install.ps1 -CaFile`. **인증서 검증 끄기 옵션 없음.**

### 포트 지정 요약

| 원하는 주소 | 예시 |
|---|---|
| `https://host:8443` | `--server host --port 8443` |
| URL에 포트 포함 | `--server https://host:8443` |
| 시험 HTTP | `--server 10.0.0.10 --port 8000 --http` |

---

## 4. 취약점·샘플·테스트

- **피드**: Vulnerability → 피드 동기화 (NVD/KEV/KISA/EOL). 불확실 결과는 **추가 확인 필요**.
- **샘플 데이터**: Settings → 샘플. 운영 전 삭제. `data_source=sample`로 구분.
- **테스트**:

```bash
cd backend && python -m pytest tests -q
cd ../agent && python -m pytest tests -q
cd ../frontend && npm run build
```

---

## 5. GitHub 공개 배포 절차

```bash
cd infra_inventory
git init
git add .
git status    # .env / backend/data / agent.json 이 보이면 안 됨
git commit -m "Initial public release of Infra Inventory"
git branch -M main
git remote add origin https://github.com/<YOUR_ORG>/infra-inventory.git
git push -u origin main
```

`<YOUR_ORG>`를 본인 조직/계정으로 바꾸세요. Release 생성 시 Windows EXE 자동 빌드가 가능합니다.

---

## 검증 상태 (정직하게)

| 항목 | 상태 |
|---|---|
| 백엔드·매칭·리포트 | 테스트 + 로컬 실행 확인 |
| Windows 11 Agent | 개발 PC에서 실수집 확인 |
| Linux / Windows Server 전 SKU | 코드·단위 테스트 (전 버전 실서버 미검증) |
| PostgreSQL·운영 TLS | 코드 지원, **환경별 자체 검증 필요** |

라이선스: [MIT](../LICENSE)
