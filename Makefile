# ──────────────────────────────────────────────
# Repository Guard Sentinel — Makefile
# 개발 워크플로우 자동화
# ──────────────────────────────────────────────

.PHONY: setup test lint fmt docker-build docker-up docker-down clean help

# 기본 타겟
.DEFAULT_GOAL := help

# 변수
PYTHON := python3
VENV := .venv
PIP := $(VENV)/bin/pip
PYTEST := $(VENV)/bin/pytest
RUFF := $(VENV)/bin/ruff
MYPY := $(VENV)/bin/mypy

# ────────────────────────────────────────────
# 개발 환경 설정
# ────────────────────────────────────────────

setup: ## 가상환경 생성 및 개발 의존성 설치
	@echo "🔧 가상환경 생성 중..."
	$(PYTHON) -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install -e ".[dev]"
	@echo "✅ 개발 환경 설정 완료"
	@echo "   활성화: source $(VENV)/bin/activate"

# ────────────────────────────────────────────
# 테스트 및 검증
# ────────────────────────────────────────────

test: ## Pytest 단위 테스트 실행
	@echo "🧪 테스트 실행 중..."
	PYTHONPATH=. $(PYTEST) tests/ -v --tb=short

test-cov: ## 커버리지 포함 테스트 실행
	@echo "🧪 커버리지 테스트 실행 중..."
	$(PYTEST) tests/ -v --cov=sentinel --cov-report=term-missing

# ────────────────────────────────────────────
# 코드 품질
# ────────────────────────────────────────────

lint: ## Ruff 린트 + Mypy 타입 체크
	@echo "🔍 Ruff 린트 검사 중..."
	$(RUFF) check sentinel/ tests/
	@echo "🔍 Mypy 타입 검사 중..."
	$(MYPY) sentinel/ --ignore-missing-imports
	@echo "✅ 린트 검사 완료"

fmt: ## Ruff 코드 포맷 정렬
	@echo "🎨 코드 포맷 정렬 중..."
	$(RUFF) format sentinel/ tests/
	$(RUFF) check --fix sentinel/ tests/
	@echo "✅ 포맷 정렬 완료"

fmt-check: ## 포맷 정렬 확인 (변경 없음)
	@echo "🔍 포맷 정렬 확인 중..."
	$(RUFF) format --check sentinel/ tests/

# ────────────────────────────────────────────
# Docker
# ────────────────────────────────────────────

docker-build: ## Docker 이미지 빌드
	@echo "🐳 Docker 이미지 빌드 중..."
	docker compose build

docker-up: ## Docker Compose 서비스 기동
	@echo "🐳 서비스 기동 중..."
	docker compose up -d
	@echo "✅ Sentinel API: http://localhost:8300"
	@echo "   헬스체크: http://localhost:8300/health"
	@echo "   API 문서: http://localhost:8300/docs"

docker-down: ## Docker Compose 서비스 종료
	@echo "🐳 서비스 종료 중..."
	docker compose down

docker-logs: ## Docker 로그 확인
	docker compose logs -f sentinel-api

# ────────────────────────────────────────────
# 유틸리티
# ────────────────────────────────────────────

clean: ## 빌드 캐시 및 임시 파일 정리
	@echo "🧹 정리 중..."
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true
	rm -rf .mypy_cache .pytest_cache .ruff_cache htmlcov .coverage dist build
	@echo "✅ 정리 완료"

smoke: ## 로컬 스모크 테스트 (서비스 기동 상태 필요)
	@echo "🔥 스모크 테스트 실행 중..."
	@curl -sf http://localhost:8300/health | python3 -m json.tool && echo "✅ 헬스체크 통과" || echo "❌ 헬스체크 실패"

# ────────────────────────────────────────────
# 도움말
# ────────────────────────────────────────────

help: ## 사용 가능한 Make 타겟 목록
	@echo "Repository Guard Sentinel — Make 타겟"
	@echo "────────────────────────────────────"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'
