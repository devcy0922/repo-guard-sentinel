"""GitleaksRunner —业界 표준 시크릿 스캐너(gitleaks) 래퍼.

자체 regex 재구현 대신 gitleaks 바이너리를 subprocess로 실행하여
수천 개의 검증된 패턴 + 엔트로피 탐지를 활용한다.
gitleaks가 설치되어 있지 않으면 조용히 스킵하고
기존 SecretScanner(regex)가 백업으로 동작한다.

PolicyConfig에 추가 설정:
    static.gitleaks.enabled   (기본 True)
    static.gitleaks.binary    (기본 "gitleaks")
    static.gitleaks.timeout_s (기본 30)
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from sentinel.core.models import ChangeSet, PolicyConfig
from sentinel.core.result import Severity, Violation
from sentinel.scanners.base import BaseScanner

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "critical": Severity.high,
    "high": Severity.high,
    "medium": Severity.medium,
    "low": Severity.low,
}


class GitleaksRunner(BaseScanner):
    """gitleaks 바이너리를 diff 모드로 실행하는 시크릿 스캐너 래퍼.

    ChangeSet의 added_lines를 unified diff로 재조립해
    ``gitleaks dir`` 대신 stdin/diff 파일 모드로 스캔한다.
    """

    SCANNER_NAME = "gitleaks"

    def scan(self, changes: ChangeSet, config: PolicyConfig) -> list[Violation]:
        """gitleaks로 변경 라인을 스캔하여 위반 목록을 반환한다.

        Args:
            changes: PR/커밋의 변경집합.
            config: 정책 설정.

        Returns:
            gitleaks가 발견한 위반 항목 리스트.
            (gitleaks 미설치/실패 시 빈 리스트 — SecretScanner가 백업)
        """
        gitleaks_cfg = getattr(config.static, "gitleaks", None)
        if gitleaks_cfg is not None and not gitleaks_cfg.enabled:
            logger.debug("gitleaks 비활성화 설정 — 스킵")
            return []

        binary = shutil.which(
            getattr(gitleaks_cfg, "binary", "gitleaks") if gitleaks_cfg else "gitleaks"
        )
        if binary is None:
            logger.info("gitleaks 바이너리 미설치 — SecretScanner regex로 대체")
            return []

        diff_text = self._reconstruct_diff(changes)
        if not diff_text:
            return []

        timeout_s = getattr(gitleaks_cfg, "timeout_s", 30) if gitleaks_cfg else 30

        with tempfile.TemporaryDirectory() as tmpdir:
            diff_path = Path(tmpdir) / "changes.patch"
            diff_path.write_text(diff_text, encoding="utf-8")
            report_path = Path(tmpdir) / "report.json"

            try:
                subprocess.run(
                    [
                        binary,
                        "git",
                        "--no-git",
                        "--redact",
                        f"--report-path={report_path}",
                        "-s",
                        str(diff_path),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=timeout_s,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                logger.warning("gitleaks 실행 시간 초과(%ss) — 스킵", timeout_s)
                return []
            except OSError as exc:
                logger.warning("gitleaks 실행 실패: %s — 스킵", exc)
                return []

            if not report_path.exists():
                return []

            try:
                findings: list[dict[str, Any]] = json.loads(report_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                logger.warning("gitleaks 리포트 파싱 실패 — 스킵")
                return []

        return self._to_violations(findings)

    # ------------------------------------------------------------------

    @staticmethod
    def _reconstruct_diff(changes: ChangeSet) -> str:
        """ChangeSet을 unified diff 텍스트로 재조립한다."""
        chunks: list[str] = []
        for f in changes.files:
            if not f.added_lines and not f.deleted_lines:
                continue
            chunks.append(f"diff --git a/{f.path} b/{f.path}")
            chunks.append(f"--- a/{f.path}")
            chunks.append(f"+++ b/{f.path}")
            chunks.append("@@ -1 +1 @@")
            for line in f.deleted_lines:
                chunks.append(f"-{line.content}")
            for line in f.added_lines:
                chunks.append(f"+{line.content}")
        return "\n".join(chunks) + "\n" if chunks else ""

    @staticmethod
    def _to_violations(findings: list[dict[str, Any]]) -> list[Violation]:
        """gitleaks JSON finding을 Violation으로 변환한다."""
        violations: list[Violation] = []
        for f in findings:
            meta = f.get("Metadata") or {}
            rule_id = (f.get("RuleID") or "secret").lower().replace(" ", "-")
            severity = _SEVERITY_MAP.get(str(meta.get("Severity", "high")).lower(), Severity.high)
            file_path = str(f.get("File", "")).split(":")[0] or "unknown"
            violations.append(
                Violation(
                    rule_id=f"SEC-GL-{rule_id[:32]}",
                    severity=severity,
                    title=f"gitleaks 탐지: {f.get('RuleID', 'secret')}",
                    file=file_path,
                    line=int(f.get("StartLine") or f.get("Line") or 0) or None,
                    current_value=str(f.get("Redacted") or f.get("Match", ""))[:80],
                    reason=(
                        f"gitleaks 규칙 '{f.get('RuleID')}' 매칭 "
                        f"(커밋 {str(f.get('Commit', ''))[:8]})"
                    ),
                    source="static",
                )
            )
        return violations


__all__ = ["GitleaksRunner"]
