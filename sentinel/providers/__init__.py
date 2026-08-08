"""LLM 프로바이더 모듈.

다양한 LLM 백엔드(Govail Gateway, OpenAI, Mock 등)에 대한
통합 인터페이스를 제공합니다.
"""

from typing import Optional
from sentinel.providers.base import BaseLLMProvider
from sentinel.providers.govail import GovailProvider
from sentinel.providers.mock import MockProvider
from sentinel.core.config import get_settings

def get_llm_provider(provider_name: Optional[str] = None) -> BaseLLMProvider:
    """지정된 프로바이더명에 기반하여 LLM 프로바이더 인스턴스를 생성 및 반환합니다.

    Args:
        provider_name: 프로바이더 식별자. None이면 전역 설정값을 사용합니다.

    Returns:
        BaseLLMProvider 상속 인스턴스.
    """
    settings = get_settings()
    name = (provider_name or settings.DEFAULT_LLM_PROVIDER).lower()

    if name == "govail":
        return GovailProvider(
            gateway_url=settings.GOVAIL_GATEWAY_URL,
            api_key=settings.GOVAIL_API_KEY or "mock-key",
            model=settings.GOVAIL_REVIEW_MODEL
        )
    
    # 기본은 MockProvider
    return MockProvider()
