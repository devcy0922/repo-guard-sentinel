"""LLM 프로바이더 추상 기본 클래스.

모든 LLM 프로바이더는 이 ABC를 상속하여 chat() 및 is_available()을
구현해야 합니다.
"""

from abc import ABC, abstractmethod


class BaseLLMProvider(ABC):
    """LLM 프로바이더 추상 기본 클래스.

    모든 프로바이더는 이 클래스를 상속하고,
    chat()과 is_available() 메서드를 구현해야 합니다.
    """

    # 서브클래스에서 오버라이드할 프로바이더 식별 이름
    provider_name: str = "base"

    @abstractmethod
    async def chat(self, messages: list[dict], **kwargs) -> str:
        """LLM에 채팅 메시지를 전송하고 응답을 반환합니다.

        Args:
            messages: OpenAI 호환 메시지 배열 (role, content).
            **kwargs: 추가 파라미터 (temperature, max_tokens 등).

        Returns:
            LLM 응답 텍스트 문자열.

        Raises:
            Exception: LLM 호출 실패 시.
        """
        ...

    @abstractmethod
    async def is_available(self) -> bool:
        """프로바이더가 현재 사용 가능한 상태인지 확인합니다.

        Returns:
            사용 가능하면 True, 아니면 False.
        """
        ...

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} provider_name={self.provider_name!r}>"
