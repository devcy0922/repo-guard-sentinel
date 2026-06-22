#!/usr/bin/env bash
# ──────────────────────────────────────────────
# Repository Guard Sentinel — CLI 설치 스크립트
# sentinel CLI를 /usr/local/bin에 설치합니다.
# ──────────────────────────────────────────────

set -euo pipefail

# 색상
GREEN='\033[0;32m'
BLUE='\033[0;34m'
RED='\033[0;31m'
NC='\033[0m'

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLI_SOURCE="${SCRIPT_DIR}/sentinel"
INSTALL_DIR="/usr/local/bin"
INSTALL_TARGET="${INSTALL_DIR}/sentinel"

echo -e "${BLUE}🛡️  Repository Guard Sentinel CLI 설치${NC}"
echo ""

# CLI 스크립트 존재 확인
if [[ ! -f "${CLI_SOURCE}" ]]; then
    echo -e "${RED}❌ CLI 스크립트를 찾을 수 없습니다: ${CLI_SOURCE}${NC}"
    exit 1
fi

# 설치 디렉토리 권한 확인
if [[ -w "${INSTALL_DIR}" ]]; then
    cp "${CLI_SOURCE}" "${INSTALL_TARGET}"
    chmod +x "${INSTALL_TARGET}"
else
    echo "관리자 권한이 필요합니다..."
    sudo cp "${CLI_SOURCE}" "${INSTALL_TARGET}"
    sudo chmod +x "${INSTALL_TARGET}"
fi

echo -e "${GREEN}✅ 설치 완료: ${INSTALL_TARGET}${NC}"
echo ""
echo "사용법:"
echo "  sentinel --help          도움말 보기"
echo "  sentinel health          서버 상태 확인"
echo "  sentinel scan .          현재 디렉토리 스캔"
echo "  sentinel scan-diff       git diff 기반 스캔"
echo ""
echo "환경변수 설정 (선택사항):"
echo "  export SENTINEL_URL=http://localhost:8300"
echo "  export SENTINEL_TOKEN=your-token"
