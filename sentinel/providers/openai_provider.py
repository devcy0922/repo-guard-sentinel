"""OpenAI LLM 프로바이더.

OpenAI API를 직접 호출하여 LLM 추론을 수행합니다.
Govail 게이트웨이를 경유하지 않으므로, DLP 정책은
Sentinel 자체 스캐너에 의존합니다.
"""

import logging

import httpx

from sentinel.providers.base import BaseLLMProvider

logger = logging.getLogger(__name__)

# OpenAI API 기본 엔드포인트
_OPENAI_BASE_URL = "https://api.openai.com/v1"


class OpenAIProvider(BaseLLMProvider):
    """OpenAI API 직접 호출 프로바이더.

    OpenAI의 /chat/completions 엔드포인트를 통해
    GPT 모델 추론을 수행합니다.
    """

    provider_name: str = "openai"

    def __init__(
        self,
        api_key: str,
        model: str = "gpt-4o-mini",
        base_url: str | None = None,
        timeout: float = 90.0,
    ) -> None:
        """OpenAI 프로바이더를 초기화합니다.

        Args:
            api_key: OpenAI API 키.
            model: 사용할 모델명 (기본값: "gpt-4o-mini").
            base_url: API 기본 URL 오버라이드 (OpenAI 호환 서버용).
            timeout: HTTP 요청 타임아웃 (초).
        """
        self._api_key = api_key
        self._model = model
        self._base_url = (base_url or _OPENAI_BASE_URL).rstrip("/")
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
        )

    async def chat(self, messages: list[dict], **kwargs) -> str:
        """OpenAI API로 채팅 요청을 전송합니다.

        Args:
            messages: OpenAI 호환 메시지 배열.
            **kwargs: temperature, max_tokens 등 추가 파라미터.

        Returns:
            LLM 응답 텍스트.

        Raises:
            httpx.HTTPStatusError: API 호출 실패 시.
        """
        url = f"{self._base_url}/chat/completions"
        payload: dict = {
            "model": kwargs.get("model", self._model),
            "messages": messages,
        }

        # 선택적 파라미터 추가
        if "temperature" in kwargs:
            payload["temperature"] = kwargs["temperature"]
        if "max_tokens" in kwargs:
            payload["max_tokens"] = kwargs["max_tokens"]
        if "response_format" in kwargs:
            payload["response_format"] = kwargs["response_format"]

        logger.debug("OpenAI API 요청: %s (모델: %s)", url, payload["model"])

        response = await self._client.post(url, json=payload)
        response.raise_for_status()

        data = response.json()
        content: str = data["choices"][0]["message"]["content"]
        logger.debug("OpenAI 응답 수신 완료 (길이: %d)", len(content))
        return content

    async def is_available(self) -> bool:
        """API 키 존재 여부 및 모델 목록 조회로 가용성을 확인합니다.

        Returns:
            API 키가 설정되어 있고 테스트 호출이 성공하면 True.
        """
        if not self._api_key:
            logger.warning("OpenAI API 키가 설정되지 않았습니다.")
            return False

        try:
            # /models 엔드포인트로 가용성 확인 (가벼운 요청)
            response = await self._client.get(
                f"{self._base_url}/models",
                timeout=httpx.Timeout(10.0),
            )
            return response.status_code == 200
        except (httpx.HTTPError, Exception) as e:
            logger.warning("OpenAI API 가용성 확인 실패: %s", e)
            return False

    async def close(self) -> None:
        """HTTP 클라이언트를 정리합니다."""
        await self._client.aclose()
