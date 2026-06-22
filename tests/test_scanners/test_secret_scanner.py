"""SecretScanner 단위 테스트.

각 시크릿 패턴의 탐지/미탐지를 검증합니다.
"""

from __future__ import annotations

import pytest

from sentinel.core.models import (
    ChangedFile,
    ChangedLine,
    ChangeSet,
    PolicyConfig,
    SecretPatternsConfig,
    StaticScanConfig,
)
from sentinel.core.result import Severity
from sentinel.scanners.secret_scanner import SecretScanner


def _make_changeset(lines: list[str], path: str = "app.py") -> ChangeSet:
    """테스트용 ChangeSet 헬퍼."""
    return ChangeSet(
        files=[
            ChangedFile(
                path=path,
                added_lines=[
                    ChangedLine(line_number=i + 1, content=line)
                    for i, line in enumerate(lines)
                ],
            )
        ]
    )


def _default_config() -> PolicyConfig:
    """기본 PolicyConfig 헬퍼."""
    return PolicyConfig()


class TestSecretScanner:
    """시크릿 스캐너 테스트 스위트."""

    def setup_method(self) -> None:
        """각 테스트 메서드 전에 스캐너 인스턴스를 생성한다."""
        self.scanner = SecretScanner()
        self.config = _default_config()

    # ── AWS Access Key ──

    def test_detect_aws_access_key(self) -> None:
        """AWS Access Key ID를 탐지한다."""
        changes = _make_changeset(["aws_key = 'AKIAIOSFODNN7EXAMPLE'"])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1
        assert any(v.rule_id == "SEC-001" for v in violations)
        assert any("AWS" in v.title for v in violations)

    # ── GitHub Token ──

    def test_detect_github_token(self) -> None:
        """GitHub Personal Access Token을 탐지한다."""
        token = "ghp_" + "A" * 36
        changes = _make_changeset([f'GITHUB_TOKEN = "{token}"'])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1
        assert any("GitHub" in v.title for v in violations)

    # ── GitLab Token ──

    def test_detect_gitlab_token(self) -> None:
        """GitLab Personal Access Token을 탐지한다."""
        token = "glpat-" + "a" * 20
        changes = _make_changeset([f"token = '{token}'"])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1
        assert any("GitLab" in v.title for v in violations)

    # ── Generic API Key ──

    def test_detect_generic_api_key(self) -> None:
        """일반 API 키 패턴을 탐지한다."""
        changes = _make_changeset(
            ["api_key = 'abcdefghij1234567890klmn'"]
        )
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1

    # ── OpenAI Key ──

    def test_detect_openai_key(self) -> None:
        """OpenAI API 키를 탐지한다."""
        key = "sk-" + "a" * 48
        changes = _make_changeset([f"OPENAI_API_KEY = '{key}'"])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1
        assert any("OpenAI" in v.title for v in violations)

    # ── Bearer Token ──

    def test_detect_bearer_token(self) -> None:
        """코드 내 Bearer 토큰을 탐지한다."""
        changes = _make_changeset(
            ["""headers = {"Authorization": "Bearer eyJhbGciOiJIUzI1NiIsIn"}"""]
        )
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1

    # ── Private Key ──

    def test_detect_private_key(self) -> None:
        """PEM 개인 키 헤더를 탐지한다."""
        changes = _make_changeset(
            ["-----BEGIN RSA PRIVATE KEY-----"]
        )
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1
        assert violations[0].severity == Severity.high

    # ── Password Assignment ──

    def test_detect_password_assignment(self) -> None:
        """패스워드 할당 패턴을 탐지한다."""
        changes = _make_changeset(
            ["password = 'SuperSecret123!'"]
        )
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1

    # ── 정상 코드 (미탐지) ──

    def test_no_false_positive_normal_code(self) -> None:
        """일반 코드에서는 위반이 발생하지 않는다."""
        changes = _make_changeset([
            "def hello_world():",
            '    return "Hello, World!"',
            "x = 42",
            "# 이것은 주석입니다",
        ])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) == 0

    # ── 사용자 정의 패턴 ──

    def test_custom_pattern(self) -> None:
        """사용자 정의 추가 패턴으로 탐지한다."""
        config = PolicyConfig(
            static=StaticScanConfig(
                secrets=SecretPatternsConfig(
                    patterns=[r"CUSTOM_TOKEN_[A-Z]{20,}"]
                )
            )
        )
        token = "CUSTOM_TOKEN_" + "A" * 25
        changes = _make_changeset([f'token = "{token}"'])
        violations = self.scanner.scan(changes, config)
        assert len(violations) >= 1
        assert any("사용자 정의" in v.title for v in violations)

    # ── 마스킹 ──

    def test_matched_value_is_masked(self) -> None:
        """탐지된 값이 마스킹 처리되어 저장된다."""
        changes = _make_changeset(
            ["-----BEGIN PRIVATE KEY-----"]
        )
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1
        assert "***" in violations[0].current_value

    # ── 스캐너 소스 ──

    def test_source_is_static(self) -> None:
        """위반 항목의 source가 'static'으로 기록된다."""
        changes = _make_changeset(["-----BEGIN EC PRIVATE KEY-----"])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1
        assert violations[0].source == "static"
