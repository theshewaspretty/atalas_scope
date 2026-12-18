# 백엔드(API + 빌드된 프론트엔드) 실행.  conda activate infra_inventory 후 실행하세요.
#   .\scripts\run_backend.ps1                 # 127.0.0.1:8000 (로컬 전용)
#   .\scripts\run_backend.ps1 -BindHost 0.0.0.0   # 다른 서버의 Agent 가 접속해야 할 때 (TLS 구성 후 사용)
param(
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8000
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $root "frontend\dist\index.html"))) {
    Write-Warning "frontend/dist 가 없습니다. 웹 화면을 쓰려면 먼저:  cd frontend; npm install; npm run build"
}
if ($BindHost -ne "127.0.0.1" -and $BindHost -ne "localhost") {
    Write-Warning "외부 인터페이스에 바인딩합니다. 운영 환경에서는 TLS(리버스 프록시)와 INFRA_REQUIRE_HTTPS_FOR_AGENTS=true 를 설정하세요."
}
Set-Location (Join-Path $root "backend")
python -m uvicorn app.main:app --host $BindHost --port $Port
