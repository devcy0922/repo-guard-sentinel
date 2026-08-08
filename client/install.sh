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
YELLOW='\033[0;33m'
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

# 설치 디렉토리 권한 확인 및 복사
if [[ -w "${INSTALL_DIR}" ]]; then
    cp "${CLI_SOURCE}" "${INSTALL_TARGET}"
    chmod +x "${INSTALL_TARGET}"
    echo -e "${GREEN}✅ 시스템 전역 설치 완료: ${INSTALL_TARGET}${NC}"
else
    USER_BIN_DIR="${HOME}/.local/bin"
    echo -e "관리자 권한이 없으므로 사용자 로컬 디렉토리(${USER_BIN_DIR})에 설치를 시도합니다..."
    mkdir -p "${USER_BIN_DIR}"
    INSTALL_TARGET="${USER_BIN_DIR}/sentinel"
    cp "${CLI_SOURCE}" "${INSTALL_TARGET}"
    chmod +x "${INSTALL_TARGET}"
    echo -e "${GREEN}✅ 사용자 로컬 설치 완료: ${INSTALL_TARGET}${NC}"
    echo -e "${YELLOW}주의: ${USER_BIN_DIR} 경로가 PATH 환경변수에 등록되어 있어야 합니다.${NC}"
    echo -e "     예: export PATH=\"${USER_BIN_DIR}:\$PATH\""
fi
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
