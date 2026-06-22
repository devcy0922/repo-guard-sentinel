"""
스캔 결과 데이터 모델.

정적 분석 및 LLM 리뷰 결과를 일관된 형태로 표현하기 위한
열거형, 위반 사항, 수정 제안, 통계 등의 데이터 모델을 제공합니다.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """위반 심각도 수준.

    Attributes:
        high: 즉시 차단이 필요한 심각한 보안 위반.
        medium: 경고 수준의 정책 위반.
        low: 개선 권고 수준.
        info: 참고 정보.
    """

    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class Verdict(str, Enum):
    """최종 판정 결과.

    Attributes:
        safe: 위반 사항 없음, 안전함.
        warn: 경고 수준 위반 발견, 검토 필요.
        block: 심각한 위반 발견, 커밋 차단 권고.
    """

    safe = "safe"
    warn = "warn"
    block = "block"


class Violation(BaseModel):
    """탐지된 위반 사항.

    단일 보안 위반 또는 정책 위반을 표현합니다.

    Attributes:
        severity: 위반 심각도.
        title: 위반 제목 (요약).
        file: 위반이 발생한 파일 경로.
        line: 위반이 발생한 라인 번호 (선택).
        current_value: 현재 위반 코드/값.
        reason: 위반 사유 상세 설명.
        rule_id: 적용된 규칙 식별자 (선택).
        source: 탐지 출처 (static, llm, logic).
    """

    severity: Severity
    title: str
    file: str
    line: Optional[int] = None
    current_value: str
    reason: str
    rule_id: Optional[str] = None
    source: str = "static"


class FixSuggestion(BaseModel):
    """자동 수정 제안.

    위반 사항에 대한 구체적인 코드 수정 방안을 제시합니다.

    Attributes:
        file: 수정 대상 파일 경로.
        line: 수정 대상 라인 번호.
        current_value: 현재 코드/값.
        suggested_value: 제안하는 수정 코드/값.
        instruction: 수정 방법에 대한 설명.
    """

    file: str
    line: int
    current_value: str
    suggested_value: str
    instruction: str


class ScanStats(BaseModel):
    """스캔 실행 통계.

    스캔 수행 시간, 대상 파일 수, LLM 호출 횟수 등을 기록합니다.

    Attributes:
        duration_ms: 스캔 소요 시간 (밀리초).
        files_scanned: 검사한 파일 수.
        llm_calls: LLM API 호출 횟수.
    """

    duration_ms: int = 0
    files_scanned: int = 0
    llm_calls: int = 0


class ScanResult(BaseModel):
    """스캔 최종 결과.

    전체 스캔의 판정, 위반 사항 목록, 수정 제안, 보고서, 통계를 포함합니다.

    Attributes:
        verdict: 최종 판정 (safe/warn/block).
        violations: 탐지된 위반 사항 목록.
        fixes: 자동 수정 제안 목록.
        report: 마크다운 형식의 요약 보고서.
        stats: 스캔 실행 통계.
    """

    verdict: Verdict = Verdict.safe
    violations: list[Violation] = Field(default_factory=list)
    fixes: list[FixSuggestion] = Field(default_factory=list)
    report: str = ""
    stats: ScanStats = Field(default_factory=ScanStats)

    @property
    def has_violations(self) -> bool:
        """위반 사항이 하나라도 존재하는지 확인합니다.

        Returns:
            bool: 위반 사항 존재 여부.
        """
        return len(self.violations) > 0

    def add_violation(self, violation: Violation) -> None:
        """위반 사항을 추가하고 최종 판정을 자동 갱신합니다.

        high 심각도가 추가되면 verdict를 block으로,
        medium 심각도가 추가되면 verdict를 warn 이상으로 승격합니다.

        Args:
            violation: 추가할 위반 사항.
        """
        self.violations.append(violation)
        self._update_verdict(violation.severity)

    def add_violations(self, violations: list[Violation]) -> None:
        """복수의 위반 사항을 일괄 추가하고 최종 판정을 갱신합니다.

        Args:
            violations: 추가할 위반 사항 목록.
        """
        for v in violations:
            self.add_violation(v)

    def attach_fixes(self, fixes: list[FixSuggestion]) -> None:
        """수정 제안을 첨부합니다.

        Args:
            fixes: 첨부할 수정 제안 목록.
        """
        self.fixes.extend(fixes)

    def _update_verdict(self, severity: Severity) -> None:
        """위반 심각도에 따라 최종 판정을 갱신합니다.

        판정은 단방향으로만 승격됩니다 (safe → warn → block).

        Args:
            severity: 새로 추가된 위반의 심각도.
        """
        _VERDICT_PRIORITY = {Verdict.safe: 0, Verdict.warn: 1, Verdict.block: 2}

        if severity == Severity.high:
            new_verdict = Verdict.block
        elif severity == Severity.medium:
            new_verdict = Verdict.warn
        else:
            # low, info는 판정에 영향을 주지 않음
            return

        if _VERDICT_PRIORITY[new_verdict] > _VERDICT_PRIORITY[self.verdict]:
            self.verdict = new_verdict
