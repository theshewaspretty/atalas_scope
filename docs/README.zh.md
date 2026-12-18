# Infra Inventory（中文指南）

通过只读 Agent 采集本地机房与多云（VPC）服务器的资产信息（CMDB + ITAM），
并在 Web 平台中结合 **NVD CVE / CVSS / CISA KEV / KISA 保护国 / EOL** 进行漏洞诊断与处置管理。

**截图、演示 GIF、Docker 快速开始见英文 README：** [../README.md](../README.md)

- 한국어: [README.ko.md](README.ko.md)
- 安全: [../SECURITY.md](../SECURITY.md) · 贡献: [../CONTRIBUTING.md](../CONTRIBUTING.md) · Agent: [../agent/install/README.md](../agent/install/README.md)

### Docker 快速启动（推荐）

```bash
export POSTGRES_PASSWORD='强密码'
docker compose up --build -d
# http://127.0.0.1:8000
docker compose exec app cat /app/backend/data/initial_admin_password.txt
```

---

## 公开 GitHub：密钥绝不入库

本仓库面向 **公开** 发布。以下内容 **禁止提交**（已在 `.gitignore` 中排除）：

| 内容 | 位置 |
|---|---|
| 数据库 | `backend/data/*.db*` |
| JWT / 加密密钥 | `backend/data/secret.key`、`encryption.key` 或环境变量 |
| 初始管理员密码文件 | `backend/data/initial_admin_password.txt` |
| 后端配置 | `backend/.env`（仅公开 `.env.example`） |
| Agent 凭据 | `agent.json`、注册令牌 `iit_…` |
| 云厂商 / NVD API Key、TLS 私钥 | 仅保存在密钥管理系统或本机 |

每台机器：

```bash
cp backend/.env.example backend/.env
# 仅在本地填写密钥
```

---

## 架构简介

```text
[Windows/Linux Agent] --HTTPS--> [反向代理/TLS] --> [FastAPI]
                                                   |-- PostgreSQL（生产）或 SQLite（试验）
                                                   |-- 托管 React 前端
```

**关于端口（重要）**

- Agent **不会**在客户端开放入站端口。
- 安装时填写的端口是 **中心服务器** 的 HTTPS（或试验 HTTP）端口。
- 客户端防火墙：允许到服务器主机:端口的 **出站**。
- 服务器防火墙：允许 HTTPS **入站**（如 443、8443）。

---

## 1. 安装中心平台

### 依赖

- Conda（Python 3.11）
- Node.js 18+（建议 20）
- （生产）PostgreSQL、TLS 反向代理

### 步骤

```bash
git clone https://github.com/<YOUR_ORG>/infra-inventory.git
cd infra-inventory
conda env create -f environment.yml
conda activate infra_inventory

cd frontend && npm install && npm run build && cd ..
cp backend/.env.example backend/.env
```

### 启动

**Windows**

```powershell
conda activate infra_inventory
.\scripts\run_backend.ps1
.\scripts\run_backend.ps1 -BindHost 0.0.0.0 -Port 8000
```

**Linux**

```bash
conda activate infra_inventory
./scripts/run_backend.sh
```

访问 `http://127.0.0.1:8000`

- 用户名：`admin`
- 初始密码：`backend/data/initial_admin_password.txt`（首次登录后修改并删除该文件）
- API 文档：`/docs`

### 常用环境变量

| 变量 | 说明 |
|---|---|
| `INFRA_DATABASE_URL` | 默认 SQLite；生产用 PostgreSQL |
| `INFRA_SECRET_KEY` / `INFRA_ENCRYPTION_KEY` | 为空则自动生成 → **务必备份** |
| `INFRA_REQUIRE_HTTPS_FOR_AGENTS` | 生产必须为 `true` |
| `INFRA_NVD_API_KEY` | 加速 NVD 同步 |
| `INFRA_CA_BUNDLE` | 公司 SSL 解密场景下的根证书 PEM |

```bash
export POSTGRES_PASSWORD='强密码'
docker compose up -d
```

---

## 2. 上线检查清单

- [ ] 修改管理员密码并删除密码文件
- [ ] 配置 TLS，开启 `INFRA_REQUIRE_HTTPS_FOR_AGENTS=true`
- [ ] PostgreSQL + 备份，数据库端口不对公网开放
- [ ] 备份或注入密钥
- [ ] 配置 NVD API Key
- [ ] 删除示例（sample）数据
- [ ] 仅推送代码到 GitHub，勿上传 `backend/data`、`.env`

---

## 3. 安装 Agent（采集端：Windows / Linux）

### 3.1 签发注册令牌

Web → **Agent Management → 注册令牌 → 签发**  
明文令牌 `iit_…` **只显示一次**。可为令牌指定环境（On-Prem / VPC）。

### 3.2 Windows 一键安装（推荐）

管理员 PowerShell：

```powershell
cd agent\install
.\install.ps1 -Server inventory.example.com -Port 8443 -Token 'iit_...'
```

将完成：注册 Agent、创建开机任务 `InfraAgent`（SYSTEM）、开始周期采集。

**类似 EXE 的方式（目标机可不装 Python）**

在构建机执行：

```powershell
conda activate infra_inventory
.\agent\install\build_windows_exe.ps1
# 输出 agent\dist\InfraAgent.exe
```

将 `InfraAgent.exe` 与 `install.ps1` 拷到目标机后执行同样命令。  
创建 GitHub Release 时，工作流 `release-agent` 可自动构建并上传 EXE。

实验室 HTTP：

```powershell
.\install.ps1 -Server 127.0.0.1 -Port 8000 -Token 'iit_...' -Http
```

### 3.3 Linux 一键安装

```bash
sudo ./agent/install/install.sh --server inventory.example.com --port 8443 --token 'iit_...'
```

启用 systemd 单元 `infra-agent.service`。

### 3.4 Python 命令行

```bash
export INFRA_AGENT_TOKEN='iit_...'
python3 -m infra_agent install --server inventory.example.com --port 8443
unset INFRA_AGENT_TOKEN
```

| 系统 | 配置文件 |
|---|---|
| Windows | `%ProgramData%\InfraAgent\agent.json` |
| Linux root | `/etc/infra-agent/agent.json` |
| Linux 用户 | `~/.config/infra-agent/agent.json` |

私有 CA：`--ca-file` / `-CaFile`。**不提供关闭证书校验的选项。**

### 端口参数

| 目标 | 写法 |
|---|---|
| `https://host:8443` | `--server host --port 8443` |
| URL 已含端口 | `--server https://host:8443` |
| 试验 HTTP | `--server 10.0.0.10 --port 8000 --http` |

---

## 4. 漏洞同步、示例数据、测试

- 漏洞源：界面 **Feed 同步**（NVD/KEV/KISA/EOL）。不确定结果标记为 **需复核（needs review）**。
- 示例数据：Settings → Sample；上线前删除。
- 测试：

```bash
cd backend && python -m pytest tests -q
cd ../agent && python -m pytest tests -q
cd ../frontend && npm run build
```

---

## 5. 发布到公开 GitHub

```bash
cd infra_inventory
git init
git add .
git status    # 不应出现 .env / backend/data / agent.json
git commit -m "Initial public release of Infra Inventory"
git branch -M main
git remote add origin https://github.com/<YOUR_ORG>/infra-inventory.git
git push -u origin main
```

将 `<YOUR_ORG>` 替换为你的组织或用户名。

---

## 验证说明（如实）

| 项目 | 状态 |
|---|---|
| 后端 API、匹配、报表 | 自动化测试 + 本地运行 |
| Windows 11 Agent | 开发机实测采集 |
| Linux / 各 Windows Server | 代码与单测；**未在全部 SKU 实测** |
| PostgreSQL / 生产 TLS | 代码支持，**需在您环境自行验证** |

许可证：[MIT](../LICENSE)
