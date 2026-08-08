"""ContextAnalyzer — LLM 기반 문맥 분석을 통한 오탐(False Positive) 제거.
"""

import json
import logging
from typing import Optional
from sentinel.core.result import Violation, Severity
from sentinel.providers import get_llm_provider
from sentinel.providers.base import BaseLLMProvider

logger = logging.getLogger(__name__)


class ContextAnalyzer:
    """LLM을 활용하여 정적 분석 결과의 오탐 여부를 검증하는 분석기."""

    def __init__(self, provider: Optional[BaseLLMProvider] = None) -> None:
        self.provider = provider or get_llm_provider()

    async def analyze(
        self,
        violations: list[Violation],
        diff_text: str,
    ) -> list[Violation]:
        """정적 스캔에서 발견된 위반 목록의 문맥을 분석하여 오탐이 아닌 유효한 위반 목록만 반환합니다.

        Args:
            violations: 정적 스캐너들이 탐지한 위반 사항 목록.
            diff_text: 변경 사항을 담고 있는 전체 diff 텍스트.

        Returns:
            오탐 필터링을 거친 유효 위반 사항 목록.
        """
        if not violations:
            return []

        # LLM 프로바이더 가용성 확인
        if not await self.provider.is_available():
            logger.warning(
                "LLM 프로바이더를 사용할 수 없습니다. 오탐 분석을 스킵하고 원본 위반 목록을 유지합니다."
            )
            return violations

        valid_violations: list[Violation] = []

        for v in violations:
            # low 나 info 등 이미 가벼운 항목은 필터링하지 않음
            if v.severity in (Severity.low, Severity.info):
                valid_violations.append(v)
                continue

            try:
                # 개별 위반 사항 검증 프롬프트 구성
                prompt = self._build_prompt(v, diff_text)
                messages = [
                    {
                        "role": "system",
                        "content": (
                            "당신은 AI 코딩 에이전트의 작업 결과물을 검증하는 전문 보안 엔지니어이자"
                            " 가드레일 에이전트입니다. 제공된 코드 변경사항(diff)과 위반 감지 정보를"
                            " 바탕으로, 해당 항목이 실제로 소스코드 저장소(Git)에 들어가면 안 되는"
                            " 기밀 유출/보안 위반(True Positive)인지, 아니면 주석 내 더미 예제, 테스트 파일용"
                            " 목 데이터 등 무해한 오탐(False Positive)인지 정밀 판단해야 합니다."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ]

                response_text = await self.provider.chat(messages, temperature=0.1)

                # JSON 파싱 시도
                result = self._parse_response(response_text)

                if result.get("is_false_positive", False):
                    logger.info(
                        "오탐 감지 및 필터링 완료: file=%s, line=%s, reason=%s",
                        v.file,
                        v.line,
                        result.get("explanation", "LLM 판단 오탐"),
                    )
                    # 오탐인 경우, 유효 목록에서 제외합니다.
                    continue
                else:
                    valid_violations.append(v)

            except Exception as exc:
                logger.exception(
                    "위반 항목 문맥 분석 중 에러 발생 (원본 위반 유지): %s",
                    exc,
                )
                valid_violations.append(v)

        return valid_violations

    def _build_prompt(self, violation: Violation, diff_text: str) -> str:
        return f"""아래의 위반 사항이 실제로 보안 유출 위반인지, 아니면 안전한 오탐(False Positive)인지 판단해주세요.

[위반 정보]
- 파일: {violation.file}
- 줄 번호: {violation.line}
- 위반 유형: {violation.rule_id or violation.title}
- 탐지된 위반 코드: `{violation.current_value}`
- 탐지 사유: {violation.reason}

[전체 변경 사항 (git diff)]
```diff
{diff_text}
```

[판단 기준]
1. 테스트 파일(예: `test_*.py`, `*_test.go`, `/tests/` 디렉토리 등) 내부의 명백한 더미 값은 '오탐(False Positive)'으로 판단하십시오. (예: API_KEY = "dummy_value", password = "test_password")
2. `.env.example` 이나 `README.md` 와 같이 템플릿 문서 속 플레이스홀더나 예시는 '오탐(False Positive)'으로 판단하십시오. (예: `192.168.0.x`, `<YOUR_API_KEY>`)
3. 실제 사내 사설 IP(`192.0.2.1`, `10.x.x.x` 등)의 경우 테스트 목 목적이 아닌 실제 인프라 연동 주소(예: DGX Spark, Temporal 서버 연결)가 코드나 설정 파일에 직접 들어간 경우라면 '실제 위반(True Positive)'입니다.
4. 비밀번호나 비밀 키가 하드코딩된 경우(실제 값) '실제 위반'입니다.

반드시 아래 JSON 형식으로만 답변을 작성하십시오. 설명이나 서론, 백틱 등은 제외하십시오.
{{
    "is_false_positive": true 또는 false,
    "explanation": "오탐 또는 실제 위반으로 판단한 구체적인 근거 설명 (한국어)"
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
                "LLM 응답 JSON 파싱 실패, 원본 유지. 응답 텍스트: %s",
                text,
            )
            return {
                "is_false_positive": False,
                "explanation": "JSON 파싱 실패",
            }
