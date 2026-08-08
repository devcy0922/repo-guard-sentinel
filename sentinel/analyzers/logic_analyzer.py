"""LogicAnalyzer — LLM 기반 설계/기획 가이드라인 정합성 검증 분석기.
"""

import json
import logging
from typing import Optional
from sentinel.core.result import Violation, Severity
from sentinel.providers import get_llm_provider
from sentinel.providers.base import BaseLLMProvider

logger = logging.getLogger(__name__)


class LogicAnalyzer:
    """설계 지침 및 비즈니스 로직 위반 사항을 LLM을 활용해 검증하는 분석기."""

    def __init__(self, provider: Optional[BaseLLMProvider] = None) -> None:
        self.provider = provider or get_llm_provider()

    async def analyze(
        self,
        diff_text: str,
        design_docs_text: str,
        rules: list[str],
    ) -> list[Violation]:
        """설계 문서 및 규칙 목록을 바탕으로 코드 변경 사항의 로직 위반 여부를 분석합니다.

        Args:
            diff_text: 변경 사항을 담고 있는 전체 diff 텍스트.
            design_docs_text: 병합된 설계/아키텍처 문서 텍스트.
            rules: 명시적인 설계 원칙/규칙 문자열 목록.

        Returns:
            발견된 설계/로직 위반 사항 목록.
        """
        if not diff_text or (not design_docs_text and not rules):
            return []

        # LLM 프로바이더 가용성 확인
        if not await self.provider.is_available():
            logger.warning(
                "LLM 프로바이더를 사용할 수 없습니다. 로직 검증을 스킵합니다."
            )
            return []

        try:
            prompt = self._build_prompt(diff_text, design_docs_text, rules)
            messages = [
                {
                    "role": "system",
                    "content": (
                        "당신은 엔터프라이즈 소프트웨어 아키텍트이자 보안 검증 에이전트입니다. "
                        "제공된 기획/설계 가이드라인 및 아키텍처 원칙 문서와 코드 변경사항(diff)을 대조하여, "
                        "코드가 설계 지침을 명백히 위반했거나 아키텍처적 위험(예: 게이트웨이 우회 직접 호출, "
                        "권한 검증 누락, 기획 명세 불일치 등)을 야기하는지 정밀 검토해야 합니다."
                    ),
                },
                {"role": "user", "content": prompt},
            ]

            response_text = await self.provider.chat(messages, temperature=0.1)
            result = self._parse_response(response_text)

            violations: list[Violation] = []
            for v_data in result.get("violations", []):
                severity_str = v_data.get("severity", "medium").lower()
                severity = (
                    Severity.high
                    if severity_str in ("high", "critical")
                    else Severity.medium
                    if severity_str == "medium"
                    else Severity.low
                )

                violations.append(
                    Violation(
                        rule_id=v_data.get("rule_id", "LOG-001"),
                        severity=severity,
                        title=v_data.get("title", "설계 가이드라인 위반"),
                        file=v_data.get("file", "unknown"),
                        line=v_data.get("line"),
                        current_value=v_data.get("current_value", ""),
                        reason=v_data.get("reason", "가이드라인 위반이 감지되었습니다."),
                        source="logic",
                    )
                )

            return violations

        except Exception as exc:
            logger.exception("설계 로직 정합성 검증 중 에러 발생: %s", exc)
            return []

    def _build_prompt(
        self,
        diff_text: str,
        design_docs_text: str,
        rules: list[str],
    ) -> str:
        rules_section = ""
        if rules:
            rules_section = "\n".join(f"- {r}" for r in rules)

        return f"""코드 변경 사항(diff)이 사내 설계 가이드라인이나 아키텍처 원칙을 위반했는지 분석해주세요.

[명시적 설계 원칙/규칙]
{rules_section or "지정된 명시적 규칙 없음"}

[설계 및 아키텍처 참조 문서 (design_docs)]
{design_docs_text or "참조 문서 내용 없음"}

[전체 변경 사항 (git diff)]
```diff
{diff_text}
```

[주요 아키텍처적 위반 예시]
1. LLM 직접 호출 우회: 외부 LLM API(예: OpenAI API 직접 호출)를 settings.LLM_BASE_URL 이나 내부 Gateway 경유 없이 직접 호출하도록 작성한 경우.
2. 비밀유지 및 보안 원칙: 기밀로 지정된 사내 호스트 도메인이나 사설 IP 주소를 예제/테스트 코드가 아닌 실제 하드코딩 설정으로 사용한 경우.
3. 거버넌스 아키텍처 준수: 설계 원칙(DLP 정책, Zero Trust 원칙)에 어긋나는 실행 경로를 생성한 경우.

반드시 아래 JSON 형식으로만 응답을 작성하십시오. 설명이나 서론, 백틱 등은 제외하십시오.
{{
    "violations": [
        {{
            "rule_id": "위반 규칙 식별자 (예: GATEWAY-BYPASS)",
            "severity": "high 또는 medium 또는 low",
            "title": "설계 위반 사항 요약",
            "file": "문제가 되는 파일 경로",
            "line": 문제가 되는 줄 번호 (정수형, 알 수 없으면 null),
            "current_value": "위반이 의심되는 코드 조각",
            "reason": "해당 코드가 설계 가이드라인의 어떤 점을 어떻게 위반했는지 설명 (한국어)"
        }}
    ]
}}
"""

    def _parse_response(self, text: str) -> dict:
        try:
            clean_text = text.strip()
            if clean_text.startswith("```json"):
                clean_text = clean_text[7:]
            if clean_text.startswith("```"):
                clean_text = clean_text[3:]
            if clean_text.endswith("```"):
                clean_text = clean_text[:-3]
            clean_text = clean_text.strip()

            return json.loads(clean_text)
        except Exception:
            logger.warning(
                "LLM 응답 JSON 파싱 실패, 로직 검증 스킵. 응답 텍스트: %s",
                text,
            )
            return {"violations": []}
