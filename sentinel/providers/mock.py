"""Mock LLM 프로바이더.

테스트 및 데모 환경에서 외부 LLM 없이 동작하는 가상 프로바이더.
입력 메시지의 키워드에 따라 사전 정의된 응답을 반환합니다.
"""

import json
import logging

from sentinel.providers.base import BaseLLMProvider

logger = logging.getLogger(__name__)

# --- Mock 응답 템플릿 ---

_VIOLATION_RESPONSE = json.dumps(
    {
        "verdict": "block",
        "confidence": 0.92,
        "violations": [
            {
                "rule": "secret_leak",
                "severity": "critical",
                "description": "하드코딩된 API 키 또는 시크릿이 감지되었습니다.",
                "file": "mock_file.py",
                "line": 42,
                "suggestion": "환경변수 또는 시크릿 매니저를 사용하세요.",
            }
        ],
        "summary": "[Mock] 보안 위반 사항이 발견되었습니다. 커밋을 차단합니다.",
    },
    ensure_ascii=False,
)

_SAFE_RESPONSE = json.dumps(
    {
        "verdict": "safe",
        "confidence": 0.95,
        "violations": [],
        "summary": "[Mock] 검토 결과 위반 사항이 없습니다. 커밋을 승인합니다.",
    },
    ensure_ascii=False,
)

_WARNING_RESPONSE = json.dumps(
    {
        "verdict": "warn",
        "confidence": 0.78,
        "violations": [
            {
                "rule": "design_deviation",
                "severity": "warning",
                "description": "설계 문서와 다른 패턴이 감지되었습니다.",
                "file": "mock_file.py",
                "line": 10,
                "suggestion": "설계 문서를 확인하고 필요 시 업데이트하세요.",
            }
        ],
        "summary": "[Mock] 경고 사항이 있습니다. 검토 후 진행하세요.",
    },
    ensure_ascii=False,
)


class MockProvider(BaseLLMProvider):
    """Mock LLM 프로바이더.

    외부 LLM 서비스 없이 동작하는 테스트/데모용 프로바이더입니다.
    입력 메시지에 특정 키워드가 포함되면 해당하는 mock 응답을 반환합니다.

    키워드 매핑:
        - "violation", "secret", "leak", "block" → 위반 판정
        - "warning", "warn", "deviation" → 경고 판정
        - 그 외 → 안전 판정
    """

    provider_name: str = "mock"

    async def chat(self, messages: list[dict], **kwargs) -> str:
        """입력 키워드에 따라 사전 정의된 mock 응답을 반환합니다.

        Args:
            messages: OpenAI 호환 메시지 배열.
            **kwargs: 무시됨.

        Returns:
            JSON 형식의 mock 응답 문자열.
        """
        # 모든 메시지 내용을 합쳐서 키워드 검색
        combined_text = " ".join(
            msg.get("content", "") for msg in messages
        ).lower()

        logger.debug("Mock 프로바이더 입력 분석 중 (길이: %d)", len(combined_text))

        # 키워드 기반 응답 선택
        violation_keywords = {"violation", "secret", "leak", "block", "hardcoded"}
        warning_keywords = {"warning", "warn", "deviation", "design"}

        if any(kw in combined_text for kw in violation_keywords):
            logger.info("Mock: 위반 키워드 감지 → block 판정 반환")
            return _VIOLATION_RESPONSE

        if any(kw in combined_text for kw in warning_keywords):
            logger.info("Mock: 경고 키워드 감지 → warn 판정 반환")
            return _WARNING_RESPONSE

        logger.info("Mock: 위반 키워드 미감지 → safe 판정 반환")
        return _SAFE_RESPONSE

    async def is_available(self) -> bool:
        """Mock 프로바이더는 항상 사용 가능합니다.

        Returns:
            항상 True.
        """
        return True
