"""Repository Guard Sentinel — FastAPI 앱 엔트리포인트.

AI 코딩 에이전트의 결과물에서 사내 기밀 유출 및 설계 위반을
검증하는 API 서비스의 메인 모듈입니다.
"""

import logging
import os
import time
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from sentinel.api.endpoints import router as api_router
from sentinel.api.models import HealthResponse

# ──────────────────────────────────────────────
# 설정
# ──────────────────────────────────────────────

__version__ = "0.1.0"

# 환경변수 기반 설정
SENTINEL_PORT = int(os.getenv("SENTINEL_PORT", "8300"))
SENTINEL_API_TOKEN = os.getenv("SENTINEL_API_TOKEN", "")
DEFAULT_LLM_PROVIDER = os.getenv("DEFAULT_LLM_PROVIDER", "mock")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

# 로깅 설정
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("sentinel")

# ──────────────────────────────────────────────
# 메트릭 (간이 Prometheus 카운터)
# ──────────────────────────────────────────────

_metrics: dict[str, int | float] = {
    "requests_total": 0,
    "scan_requests_total": 0,
    "scan_block_total": 0,
    "scan_warn_total": 0,
    "scan_safe_total": 0,
    "uptime_seconds": 0.0,
}
_start_time: float = 0.0


# ──────────────────────────────────────────────
# Lifespan 관리
# ──────────────────────────────────────────────


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """앱 생명주기 관리자.

    시작 시 LLM 프로바이더 초기화, 종료 시 리소스 정리를 수행합니다.
    """
    global _start_time
    _start_time = time.monotonic()

    logger.info("=" * 60)
    logger.info("🛡️  Repository Guard Sentinel v%s 시작", __version__)
    logger.info("   LLM 프로바이더: %s", DEFAULT_LLM_PROVIDER)
    logger.info("   포트: %d", SENTINEL_PORT)
    logger.info(
        "   인증: %s", "활성화" if SENTINEL_API_TOKEN else "비활성화 (개발 모드)"
    )
    logger.info("=" * 60)

    # TODO: LLM 프로바이더 인스턴스 생성 및 앱 state에 저장
    # app.state.llm_provider = await _create_provider()

    yield

    # 종료 정리
    logger.info("🛡️  Sentinel 종료 중...")
    # TODO: 프로바이더 close() 호출
    logger.info("🛡️  Sentinel 종료 완료")


# ──────────────────────────────────────────────
# FastAPI 앱 생성
# ──────────────────────────────────────────────

app = FastAPI(
    title="Repository Guard Sentinel",
    description="AI 코딩 에이전트의 결과물에서 사내 기밀 유출 및 설계 위반을 검증하는 서비스",
    version=__version__,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS 미들웨어 (개발 모드: 전체 허용)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # 프로덕션에서는 제한 필요
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ──────────────────────────────────────────────
# 인증 미들웨어
# ──────────────────────────────────────────────


@app.middleware("http")
async def auth_middleware(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
    """Bearer 토큰 인증 미들웨어.

    SENTINEL_API_TOKEN이 설정된 경우, API 요청에
    유효한 Bearer 토큰이 있는지 검증합니다.
    헬스체크 및 문서 엔드포인트는 인증을 건너뜁니다.
    """
    _metrics["requests_total"] += 1

    # 인증이 비활성화된 경우 바로 통과
    if not SENTINEL_API_TOKEN:
        response: Response = await call_next(request)
        return response

    # 인증 면제 경로
    exempt_paths = {"/health", "/metrics", "/docs", "/redoc", "/openapi.json"}
    if request.url.path in exempt_paths:
        response = await call_next(request)
        return response

    # Bearer 토큰 검증
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return JSONResponse(
            status_code=401,
            content={"detail": "인증 토큰이 필요합니다. Authorization: Bearer <token>"},
        )

    token = auth_header[7:]  # "Bearer " 제거
    if token != SENTINEL_API_TOKEN:
        return JSONResponse(
            status_code=403,
            content={"detail": "유효하지 않은 인증 토큰입니다."},
        )

    response = await call_next(request)
    return response


# ──────────────────────────────────────────────
# 루트 엔드포인트
# ──────────────────────────────────────────────


@app.get("/health", response_model=HealthResponse, tags=["system"])
async def health_check() -> HealthResponse:
    """서비스 헬스체크.

    Returns:
        서비스 상태, 버전, 활성 LLM 프로바이더 정보.
    """
    return HealthResponse(
        status="healthy",
        version=__version__,
        llm_provider=DEFAULT_LLM_PROVIDER,
    )


@app.get("/metrics", tags=["system"])
async def prometheus_metrics() -> PlainTextResponse:
    """Prometheus 호환 메트릭 엔드포인트.

    간이 카운터 기반 메트릭을 Prometheus exposition format으로 반환합니다.

    Returns:
        Prometheus 텍스트 포맷 메트릭.
    """
    uptime = time.monotonic() - _start_time if _start_time > 0 else 0

    lines = [
        "# HELP sentinel_requests_total 전체 요청 수",
        "# TYPE sentinel_requests_total counter",
        f'sentinel_requests_total {_metrics["requests_total"]}',
        "",
        "# HELP sentinel_scan_requests_total 스캔 요청 수",
        "# TYPE sentinel_scan_requests_total counter",
        f'sentinel_scan_requests_total {_metrics["scan_requests_total"]}',
        "",
        "# HELP sentinel_scan_verdicts_total 판정별 스캔 결과",
        "# TYPE sentinel_scan_verdicts_total counter",
        f'sentinel_scan_verdicts_total{{verdict="block"}} {_metrics["scan_block_total"]}',
        f'sentinel_scan_verdicts_total{{verdict="warn"}} {_metrics["scan_warn_total"]}',
        f'sentinel_scan_verdicts_total{{verdict="safe"}} {_metrics["scan_safe_total"]}',
        "",
        "# HELP sentinel_uptime_seconds 서비스 가동 시간 (초)",
        "# TYPE sentinel_uptime_seconds gauge",
        f"sentinel_uptime_seconds {uptime:.1f}",
        "",
        "# HELP sentinel_info 서비스 정보",
        "# TYPE sentinel_info gauge",
        f'sentinel_info{{version="{__version__}",provider="{DEFAULT_LLM_PROVIDER}"}} 1',
        "",
    ]

    return PlainTextResponse(
        content="\n".join(lines),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


# ──────────────────────────────────────────────
# API 라우터 마운트
# ──────────────────────────────────────────────

app.include_router(api_router)


# ──────────────────────────────────────────────
# 직접 실행 지원
# ──────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "sentinel.main:app",
        host="0.0.0.0",
        port=SENTINEL_PORT,
        reload=True,
        log_level=LOG_LEVEL.lower(),
    )

