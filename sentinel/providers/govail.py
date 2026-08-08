"""Govail Gateway LLM 프로바이더.

Govail AI 거버넌스 게이트웨이의 OpenAI 호환 엔드포인트를 통해
LLM 추론을 수행합니다. 게이트웨이를 경유하므로 자동으로
DLP/정책 검사가 적용됩니다.
"""

import logging

import httpx

from sentinel.providers.base import BaseLLMProvider

logger = logging.getLogger(__name__)


class GovailProvider(BaseLLMProvider):
    """Govail Gateway를 통한 LLM 프로바이더.

    Govail 게이트웨이의 /chat/completions 엔드포인트를 호출하여
    정책이 적용된 안전한 LLM 응답을 받습니다.
    """

    provider_name: str = "govail"

    def __init__(
        self,
        gateway_url: str,
        api_key: str,
        model: str = "fast",
        timeout: float = 60.0,
    ) -> None:
        """Govail 프로바이더를 초기화합니다.

        Args:
            gateway_url: Govail 게이트웨이 기본 URL (예: http://app-host.local:8080/v1).
            api_key: 게이트웨이 인증용 API 키.
            model: 사용할 모델 별칭 (기본값: "fast").
            timeout: HTTP 요청 타임아웃 (초).
        """
        self._gateway_url = gateway_url.rstrip("/")
        self._api_key = api_key
        self._model = model
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
        )

    async def chat(self, messages: list[dict], **kwargs) -> str:
        """Govail 게이트웨이를 통해 LLM 채팅 요청을 전송합니다.

        Args:
            messages: OpenAI 호환 메시지 배열.
            **kwargs: temperature, max_tokens 등 추가 파라미터.

        Returns:
            LLM 응답 텍스트.

        Raises:
            httpx.HTTPStatusError: HTTP 오류 발생 시.
        """
        url = f"{self._gateway_url}/chat/completions"
        payload: dict = {
            "model": kwargs.get("model", self._model),
            "messages": messages,
        }

        # 선택적 파라미터 추가
        if "temperature" in kwargs:
            payload["temperature"] = kwargs["temperature"]
        if "max_tokens" in kwargs:
            payload["max_tokens"] = kwargs["max_tokens"]

        logger.debug("Govail 게이트웨이 요청: %s", url)

        response = await self._client.post(url, json=payload)
        response.raise_for_status()

        data = response.json()
        message = data["choices"][0]["message"]
        content = message.get("content")
        if content is None:
            content = message.get("reasoning_content") or ""
        logger.debug("Govail 응답 수신 완료 (길이: %d)", len(content))
        return content

    async def is_available(self) -> bool:
        """게이트웨이 헬스체크 엔드포인트로 가용성을 확인합니다.

        Returns:
            게이트웨이가 응답하면 True, 아니면 False.
        """
        try:
            # 게이트웨이의 /health 또는 /models 엔드포인트 체크
            response = await self._client.get(
                f"{self._gateway_url}/models",
                timeout=httpx.Timeout(5.0),
            )
            return response.status_code == 200
        except (httpx.HTTPError, Exception) as e:
            logger.warning("Govail 게이트웨이 가용성 확인 실패: %s", e)
            return False

    async def close(self) -> None:
        """HTTP 클라이언트를 정리합니다."""
        await self._client.aclose()
