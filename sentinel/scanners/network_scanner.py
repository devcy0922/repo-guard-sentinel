"""NetworkScanner — 사설 IP 및 내부 호스트명 노출 탐지 스캐너.

RFC 1918 사설 IP 대역, 내부 호스트명 패턴을 탐지하고
화이트리스트 및 특수 상황(플레이스홀더, 주석 예시 등)을 고려합니다.
"""

from __future__ import annotations

import re

from sentinel.core.models import ChangeSet, PolicyConfig
from sentinel.core.result import Severity, Violation
from sentinel.scanners.base import BaseScanner

# ──────────────────────────────────────────────
# RFC 1918 사설 IP 패턴
# ──────────────────────────────────────────────

# 모든 RFC 1918 패턴 결합
_RE_PRIVATE_IP = re.compile(
    r"\b(?:"
    r"10\.(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){2}(?:25[0-5]|2[0-4]\d|1?\d{1,2})"
    r"|172\.(?:1[6-9]|2\d|3[01])\.(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.)(?:25[0-5]|2[0-4]\d|1?\d{1,2})"
    r"|192\.168\.(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.)(?:25[0-5]|2[0-4]\d|1?\d{1,2})"
    r")(?::\d{1,5})?\b"
)

# 호스트명 추출 (FQDN 스타일)
_RE_HOSTNAME = re.compile(
    r"\b([a-zA-Z][a-zA-Z0-9\-]*(?:\.[a-zA-Z][a-zA-Z0-9\-]*)+)\b"
)

# 주석 내 "예시:" 등의 컨텍스트 패턴
_RE_EXAMPLE_CONTEXT = re.compile(
    r"(?:예시|example|e\.g\.|예를\s*들[어면]|sample)\s*[:：]",
    re.IGNORECASE,
)

# .env.example 플레이스홀더 패턴
_RE_PLACEHOLDER = re.compile(r"[<$]\{?[A-Z_]+\}?>?")


class NetworkScanner(BaseScanner):
    """사설 IP 주소 및 내부 호스트명 노출을 탐지하는 스캐너.

    RFC 1918 대역 사설 IP와 설정된 deny 패턴에 매칭되는
    호스트명을 추가된 라인에서 탐지합니다.

    특수 처리:
        - ``.env.example`` 파일의 플레이스홀더는 허용
        - 주석 내 "예시:" 뒤의 IP는 허용
        - Docker Compose 내부 네트워크 172.x 대역은 별도 판단
    """

    SCANNER_NAME = "network_scanner"

    def scan(
        self, changes: ChangeSet, config: PolicyConfig
    ) -> list[Violation]:
        """변경된 파일의 추가 라인에서 사설 IP/내부 호스트명을 탐지한다.

        Args:
            changes: PR/커밋의 변경 집합.
            config: 정책 설정.

        Returns:
            탐지된 네트워크 정보 노출 위반 목록.
        """
        violations: list[Violation] = []
        network_cfg = config.static.network
        allow_patterns = network_cfg.allow_patterns
        deny_patterns = network_cfg.deny_patterns

        for changed_file in changes.files:
            is_env_example = changed_file.path.endswith(".env.example")
            is_docker_compose = changed_file.path.endswith(
                "docker-compose.yml"
            ) or changed_file.path.endswith("docker-compose.yaml")

            for line in changed_file.added_lines:
                content = line.content

                # ── 사설 IP 탐지 ──
                ip_violations = self._scan_private_ips(
                    content=content,
                    file_path=changed_file.path,
                    line_number=line.line_number,
                    allow_patterns=allow_patterns,
                    is_env_example=is_env_example,
                    is_docker_compose=is_docker_compose,
                )
                violations.extend(ip_violations)

                # ── 내부 호스트명 탐지 ──
                hostname_violations = self._scan_hostnames(
                    content=content,
                    file_path=changed_file.path,
                    line_number=line.line_number,
                    deny_patterns=deny_patterns,
                    allow_patterns=allow_patterns,
                    is_env_example=is_env_example,
                )
                violations.extend(hostname_violations)

        return violations

    # ── 사설 IP 스캔 ─────────────────────────────

    def _scan_private_ips(
        self,
        *,
        content: str,
        file_path: str,
        line_number: int,
        allow_patterns: list[str],
        is_env_example: bool,
        is_docker_compose: bool,
    ) -> list[Violation]:
        """라인 내 사설 IP 주소를 탐지한다.

        Args:
            content: 검사할 라인 내용.
            file_path: 파일 경로.
            line_number: 줄 번호.
            allow_patterns: 허용 패턴 목록.
            is_env_example: .env.example 파일 여부.
            is_docker_compose: docker-compose 파일 여부.

        Returns:
            위반 목록.
        """
        violations: list[Violation] = []

        for match in _RE_PRIVATE_IP.finditer(content):
            ip_value = match.group(0)
            # 포트 번호를 제거한 순수 IP만으로 화이트리스트 확인
            ip_only = ip_value.split(":")[0]

            # 화이트리스트 확인
            if self._is_in_allow_list(ip_only, allow_patterns):
                continue

            # .env.example 플레이스홀더 허용
            if is_env_example and _RE_PLACEHOLDER.search(content):
                continue

            # 주석 내 "예시:" 컨텍스트 허용
            if self._is_example_context(content, match.start()):
                continue

            # Docker Compose 172.x 대역: severity를 info로 낮춤
            severity = Severity.high
            title = f"사설 IP 주소 노출: {ip_only}"
            reason = (
                f"추가된 라인에서 RFC 1918 사설 IP 주소 '{ip_only}'가 "
                f"발견되었습니다. 사내 인프라 정보가 유출될 수 있습니다."
            )
            if is_docker_compose and ip_only.startswith("172."):
                severity = Severity.info
                title = f"Docker 내부 네트워크 IP 감지: {ip_only}"
                reason = (
                    f"Docker Compose 파일 내 172.x 대역 IP '{ip_only}'가 "
                    f"감지되었습니다. Docker 내부 네트워크로 판단됩니다."
                )

            violations.append(
                Violation(
                    rule_id="NET-001",
                    severity=severity,
                    title=title,
                    file=file_path,
                    line=line_number,
                    current_value=ip_value,
                    reason=reason,
                    source="static",
                )
            )

        return violations

    # ── 호스트명 스캔 ────────────────────────────

    def _scan_hostnames(
        self,
        *,
        content: str,
        file_path: str,
        line_number: int,
        deny_patterns: list[str],
        allow_patterns: list[str],
        is_env_example: bool,
    ) -> list[Violation]:
        """라인 내 내부 호스트명 패턴을 탐지한다.

        Args:
            content: 검사할 라인 내용.
            file_path: 파일 경로.
            line_number: 줄 번호.
            deny_patterns: 차단 호스트명 glob 패턴 목록.
            allow_patterns: 허용 호스트명 glob 패턴 목록.
            is_env_example: .env.example 파일 여부.

        Returns:
            위반 목록.
        """
        violations: list[Violation] = []

        for match in _RE_HOSTNAME.finditer(content):
            hostname = match.group(1)

            # 허용 목록 우선 확인
            if self._is_in_allow_list(hostname, allow_patterns):
                continue

            # .env.example 플레이스홀더 허용
            if is_env_example and _RE_PLACEHOLDER.search(content):
                continue

            # 차단 패턴 매칭
            if self._is_in_allow_list(hostname, deny_patterns):
                # 주석 내 "예시:" 컨텍스트 허용
                if self._is_example_context(content, match.start()):
                    continue

                violations.append(
                    Violation(
                        rule_id="NET-002",
                        severity=Severity.high,
                        title=f"내부 호스트명 노출: {hostname}",
                        file=file_path,
                        line=line_number,
                        current_value=hostname,
                        reason=(
                            f"추가된 라인에서 내부 호스트명 '{hostname}'이 "
                            f"차단 패턴에 매칭되었습니다. "
                            f"사내 인프라 구조가 노출될 수 있습니다."
                        ),
                        source="static",
                    )
                )

        return violations

    # ── 유틸리티 ─────────────────────────────────

    @staticmethod
    def _is_example_context(content: str, match_pos: int) -> bool:
        """매칭 위치 앞에 '예시:' 등의 컨텍스트가 있는지 확인한다.

        Args:
            content: 전체 라인 내용.
            match_pos: 매칭 시작 위치.

        Returns:
            예시 컨텍스트 내에 있으면 True.
        """
        prefix = content[:match_pos]
        return bool(_RE_EXAMPLE_CONTEXT.search(prefix))
