"""
Sentinel 전역 설정 관리 모듈.

pydantic-settings를 사용하여 환경변수와 .env 파일에서
애플리케이션 설정을 자동 로드합니다.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Optional

from pydantic_settings import BaseSettings, SettingsConfigDict


class SentinelSettings(BaseSettings):
    """Sentinel 서비스 전역 설정.

    환경변수 또는 .env 파일에서 설정값을 자동으로 로드합니다.
    env_prefix를 사용하지 않으므로 환경변수명을 그대로 사용합니다.

    Attributes:
        SENTINEL_PORT: 서비스 리스닝 포트.
        SENTINEL_API_TOKEN: API 인증 토큰 (미설정 시 인증 비활성화).
        DEFAULT_LLM_PROVIDER: 기본 LLM 프로바이더 (mock/govail/openai/ollama).
        GOVAIL_GATEWAY_URL: Govail 게이트웨이 엔드포인트 URL.
        GOVAIL_API_KEY: Govail 게이트웨이 인증 키.
        GOVAIL_REVIEW_MODEL: Govail 리뷰에 사용할 모델명.
        OPENAI_API_KEY: OpenAI API 키.
        OPENAI_MODEL: OpenAI 사용 모델명.
        OLLAMA_BASE_URL: Ollama 서비스 엔드포인트 URL.
        OLLAMA_MODEL: Ollama 사용 모델명.
        WORKSPACE_ROOT: 워크스페이스 루트 경로.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ── 서비스 기본 설정 ──────────────────────────────────────
    SENTINEL_PORT: int = 8300
    SENTINEL_API_TOKEN: Optional[str] = None

    # ── LLM 프로바이더 설정 ──────────────────────────────────
    DEFAULT_LLM_PROVIDER: str = "mock"

    # Govail Gateway
    GOVAIL_GATEWAY_URL: str = "http://app-host.local:8080/v1"
    GOVAIL_API_KEY: Optional[str] = None
    GOVAIL_REVIEW_MODEL: str = "fast"

    # OpenAI
    OPENAI_API_KEY: Optional[str] = None
    OPENAI_MODEL: str = "gpt-4o-mini"

    # Ollama
    OLLAMA_BASE_URL: str = "http://localhost:11434/v1"
    OLLAMA_MODEL: str = "llama3"

    # ── 워크스페이스 설정 ─────────────────────────────────────
    WORKSPACE_ROOT: str = "/srv"


@lru_cache(maxsize=1)
def get_settings() -> SentinelSettings:
    """싱글톤 설정 인스턴스를 반환합니다.

    최초 호출 시 환경변수 및 .env 파일에서 설정을 로드하며,
    이후 호출에서는 캐시된 인스턴스를 재사용합니다.

    Returns:
        SentinelSettings: 로드된 설정 인스턴스.
    """
    return SentinelSettings()
