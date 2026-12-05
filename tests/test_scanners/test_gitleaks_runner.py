"""GitleaksRunner 테스트 — gitleaks 미설치 환경에서도 안전하게 동작해야 한다."""

from __future__ import annotations

import shutil

from sentinel.core.models import ChangedFile, ChangedLine, ChangeSet, PolicyConfig
from sentinel.scanners.gitleaks_runner import GitleaksRunner


def _changes() -> ChangeSet:
    return ChangeSet(
        files=[
            ChangedFile(
                path="app/config.py",
                added_lines=[
                    ChangedLine(line_number=3, content='AWS_KEY = "AKIAIOSFODNN7EXAMPLE"'),
                ],
            )
        ]
    )


class TestGitleaksRunner:
    def test_skips_when_disabled(self):
        config = PolicyConfig()
        config.static.gitleaks.enabled = False
        assert GitleaksRunner().scan(_changes(), config) == []

    def test_returns_empty_when_binary_missing(self, monkeypatch):
        """gitleaks 미설치 시 예외 없이 빈 리스트 (SecretScanner가 백업)."""
        monkeypatch.setattr(shutil, "which", lambda _: None)
        assert GitleaksRunner().scan(_changes(), PolicyConfig()) == []

    def test_diff_reconstruction(self):
        diff = GitleaksRunner._reconstruct_diff(_changes())
        assert diff.startswith("diff --git a/app/config.py")
        assert '+AWS_KEY = "AKIAIOSFODNN7EXAMPLE"' in diff

    def test_empty_changeset_produces_no_diff(self):
        assert GitleaksRunner._reconstruct_diff(ChangeSet()) == ""

    def test_finding_conversion(self):
        findings = [
            {
                "RuleID": "aws-access-token",
                "File": "app/config.py:3",
                "StartLine": 3,
                "Redacted": "AKIA****************MPLE",
                "Commit": "abcdef1234567890",
                "Metadata": {"Severity": "critical"},
            }
        ]
        violations = GitleaksRunner._to_violations(findings)
        assert len(violations) == 1
        v = violations[0]
        assert v.file == "app/config.py"
        assert v.line == 3
        assert v.rule_id.startswith("SEC-GL-")
        assert "gitleaks" in v.title
