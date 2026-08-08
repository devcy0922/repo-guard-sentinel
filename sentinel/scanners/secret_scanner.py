"""SecretScanner — 소스 코드 내 시크릿/API 키 패턴 탐지 스캐너.

사전 정의된 정규식 패턴과 사용자 정의 패턴을 결합하여
추가된 라인에서 민감한 시크릿 문자열을 탐지합니다.
"""

from __future__ import annotations

import re
from typing import NamedTuple

from sentinel.core.models import ChangeSet, PolicyConfig
from sentinel.core.result import Severity, Violation
from sentinel.scanners.base import BaseScanner

_RE_EMPTY_ENV_ASSIGNMENT = re.compile(
    r"^\s*(?:-\s*)?[A-Za-z_][A-Za-z0-9_]*\s*[:=]\s*"
    r"(?:\"\$\{[A-Za-z_][A-Za-z0-9_]*(?::-)?\}\"|"
    r"'\$\{[A-Za-z_][A-Za-z0-9_]*(?::-)?\}'|"
    r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::-)?\})\s*$"
)

# ──────────────────────────────────────────────
# 기본 시크릿 탐지 패턴 정의
# ──────────────────────────────────────────────


class _SecretPattern(NamedTuple):
    """시크릿 탐지 패턴 정의."""

    name: str
    pattern: str
    severity: Severity


_DEFAULT_PATTERNS: list[_SecretPattern] = [
    _SecretPattern(
        name="AWS Access Key",
        pattern=r"AKIA[0-9A-Z]{16}",
        severity=Severity.high,
    ),
    _SecretPattern(
        name="GitHub Token",
        pattern=r"gh[ps]_[A-Za-z0-9_]{36,}",
        severity=Severity.high,
    ),
    _SecretPattern(
        name="GitLab Token",
        pattern=r"glpat-[A-Za-z0-9\-_]{20,}",
        severity=Severity.high,
    ),
    _SecretPattern(
        name="Generic API Key",
        pattern=r"""(?:api[_\-]?key|apikey|api_secret)\s*[=:]\s*['"]?[A-Za-z0-9_\-]{20,}""",
        severity=Severity.high,
    ),
    _SecretPattern(
        name="OpenAI Key",
        pattern=r"sk-[A-Za-z0-9]{20,}",
        severity=Severity.high,
    ),
    _SecretPattern(
        name="Bearer Token in Code",
        pattern=r"""['"]Bearer\s+[A-Za-z0-9._\-]{20,}['"]""",
        severity=Severity.high,
    ),
    _SecretPattern(
        name="Private Key Header",
        pattern=r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        severity=Severity.high,
    ),
    _SecretPattern(
        name="Password Assignment",
        pattern=r"""(?:password|passwd|pwd)\s*[=:]\s*['"][^'"]{8,}['"]""",
        severity=Severity.high,
    ),
    _SecretPattern(
        name="AWS Secret Key (contextual)",
        pattern=r"""(?:aws_secret|aws_secret_access_key|secret_key)\s*[=:]\s*['"]?[A-Za-z0-9/+=]{40}""",
        severity=Severity.high,
    ),
]


class SecretScanner(BaseScanner):
    """소스 코드에서 시크릿 및 API 키 패턴을 탐지하는 스캐너.

    기본 제공 패턴 외에 ``config.static.secrets.patterns``로
    추가 정규식 패턴을 정의할 수 있습니다.
    """

    SCANNER_NAME = "secret_scanner"

    def scan(
        self, changes: ChangeSet, config: PolicyConfig
    ) -> list[Violation]:
        """변경된 파일의 추가 라인에서 시크릿 패턴을 탐지한다.

        Args:
            changes: PR/커밋의 변경 집합.
            config: 정책 설정.

        Returns:
            탐지된 시크릿 위반 목록.
        """
        violations: list[Violation] = []
        compiled_patterns = self._compile_patterns(config)

        for changed_file in changes.files:
            for line in changed_file.added_lines:
                if self._is_safe_empty_env_assignment(line.content):
                    continue
                for name, regex, severity in compiled_patterns:
                    match = regex.search(line.content)
                    if match:
                        # 매칭된 값의 앞 4자만 노출하고 나머지는 마스킹
                        raw = match.group(0)
                        masked = self._mask_value(raw)
                        violations.append(
                            Violation(
                                rule_id="SEC-001",
                                severity=severity,
                                title=f"시크릿 패턴 탐지: {name}",
                                file=changed_file.path,
                                line=line.line_number,
                                current_value=masked,
                                reason=(
                                    f"추가된 라인에서 '{name}' 패턴에 "
                                    f"매칭되는 시크릿이 발견되었습니다."
                                ),
                                source="static",
                            )
                        )
        return violations

    # ── 내부 헬퍼 ────────────────────────────────

    def _compile_patterns(
        self, config: PolicyConfig
    ) -> list[tuple[str, re.Pattern[str], Severity]]:
        """기본 패턴과 사용자 정의 패턴을 결합하여 컴파일한다.

        Args:
            config: 정책 설정.

        Returns:
            (패턴 이름, 컴파일된 정규식, 심각도) 튜플 리스트.
        """
        compiled: list[tuple[str, re.Pattern[str], Severity]] = []

        # 기본 패턴
        for sp in _DEFAULT_PATTERNS:
            compiled.append((sp.name, re.compile(sp.pattern), sp.severity))

        # 사용자 정의 추가 패턴
        for idx, extra_pattern in enumerate(
            config.static.secrets.patterns, start=1
        ):
            compiled.append(
                (
                    f"사용자 정의 패턴 #{idx}",
                    re.compile(extra_pattern),
                    Severity.high,
                )
            )

        return compiled

    @staticmethod
    def _is_safe_empty_env_assignment(content: str) -> bool:
        """값을 포함하지 않은 환경변수 참조 할당만 안전하게 제외한다.

        `${NAME}` 또는 `${NAME:-}`가 할당값 전체인 경우만 허용한다.
        literal fallback이나 같은 줄의 추가 문자열은 예외에 포함되지 않는다.
        """
        return bool(_RE_EMPTY_ENV_ASSIGNMENT.fullmatch(content))

    @staticmethod
    def _mask_value(value: str, visible_chars: int = 4) -> str:
        """민감한 값을 마스킹 처리한다.

        앞 ``visible_chars`` 글자만 노출하고 나머지는 ``***``로 치환합니다.

        Args:
            value: 원본 문자열.
            visible_chars: 노출할 앞부분 글자 수.

        Returns:
            마스킹된 문자열.
        """
        if len(value) <= visible_chars:
            return "***"
        return value[:visible_chars] + "***"
