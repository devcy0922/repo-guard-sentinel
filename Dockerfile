# ──────────────────────────────────────────────
# Repository Guard Sentinel — Dockerfile
# AI 코딩 에이전트의 코드 변경사항을 검증하는 보안 서비스
# ──────────────────────────────────────────────

FROM python:3.11-slim AS base

# 메타데이터 라벨
LABEL maintainer="sentinel-team"
LABEL description="Repository Guard Sentinel — AI 코드 변경 검증 서비스"
LABEL version="0.1.0"

# 시스템 패키지 설치 (최소화)
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        curl \
        git \
    && rm -rf /var/lib/apt/lists/*

# 비root 사용자 생성
RUN groupadd --gid 1000 sentinel && \
    useradd --uid 1000 --gid sentinel --create-home sentinel

WORKDIR /app

# pyproject.toml 복사
COPY pyproject.toml README.md ./

# sentinel 패키지 임시 뼈대 생성 (의존성 캐싱용)
RUN mkdir sentinel && touch sentinel/__init__.py

# 의존성 설치
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir .

# 실제 소스 코드 및 설정 복사
COPY sentinel/ ./sentinel/
COPY config/ ./config/

# 실제 코드로 패키지 재설치 (의존성 없이 메타데이터/코드만 갱신)
RUN pip install --no-cache-dir --no-deps .

# 소유권 설정
RUN chown -R sentinel:sentinel /app

# 비root 사용자로 전환
USER sentinel

# 환경변수 기본값
ENV SENTINEL_PORT=8300
ENV DEFAULT_LLM_PROVIDER=mock
ENV LOG_LEVEL=INFO
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

EXPOSE 8300

# 헬스체크
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8300/health || exit 1

# uvicorn으로 앱 기동
CMD ["python", "-m", "uvicorn", "sentinel.main:app", \
     "--host", "0.0.0.0", \
     "--port", "8300", \
     "--workers", "1", \
     "--log-level", "info"]
