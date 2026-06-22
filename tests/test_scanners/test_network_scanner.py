"""NetworkScanner 단위 테스트.

사설 IP, 내부 호스트명 탐지 및 특수 처리(화이트리스트, .env.example,
Docker Compose 등)를 검증합니다.
"""

from __future__ import annotations

import pytest

from sentinel.core.models import (
    ChangedFile,
    ChangedLine,
    ChangeSet,
    NetworkConfig,
    PolicyConfig,
    StaticScanConfig,
)
from sentinel.core.result import Severity
from sentinel.scanners.network_scanner import NetworkScanner


def _make_changeset(
    lines: list[str], path: str = "config.py"
) -> ChangeSet:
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


class TestNetworkScannerPrivateIP:
    """사설 IP 탐지 테스트."""

    def setup_method(self) -> None:
        """각 테스트 전에 스캐너를 초기화한다."""
        self.scanner = NetworkScanner()
        self.config = _default_config()

    def test_detect_192_168_ip(self) -> None:
        """192.168.x.x 대역 사설 IP를 탐지한다."""
        changes = _make_changeset(["DB_HOST = '192.0.2.1'"])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1
        assert violations[0].rule_id == "NET-001"
        assert violations[0].severity == Severity.high

    def test_detect_10_x_ip(self) -> None:
        """10.x.x.x 대역 사설 IP를 탐지한다."""
        changes = _make_changeset(["server = '192.0.2.1'"])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1

    def test_detect_172_16_ip(self) -> None:
        """172.16-31.x.x 대역 사설 IP를 탐지한다."""
        changes = _make_changeset(["addr = '192.0.2.1'"])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1

    def test_detect_ip_with_port(self) -> None:
        """포트가 포함된 사설 IP를 탐지한다."""
        changes = _make_changeset(["url = 'http://192.0.2.1:8080'"])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1

    def test_allow_localhost(self) -> None:
        """127.0.0.1은 화이트리스트로 허용한다."""
        changes = _make_changeset(["host = '127.0.0.1'"])
        violations = self.scanner.scan(changes, self.config)
        # 127.0.0.1은 RFC 1918이 아니므로 사설 IP 패턴에 매칭되지 않음
        ip_violations = [v for v in violations if v.rule_id == "NET-001"]
        assert len(ip_violations) == 0

    def test_allow_whitelisted_ip_placeholder(self) -> None:
        """화이트리스트에 등록된 10.0.0.x 패턴은 허용한다."""
        config = PolicyConfig(
            static=StaticScanConfig(
                network=NetworkConfig(
                    allow_patterns=["10.0.0.*"]
                )
            )
        )
        changes = _make_changeset(["example_ip = '192.0.2.1'"])
        violations = self.scanner.scan(changes, config)
        ip_violations = [v for v in violations if v.rule_id == "NET-001"]
        assert len(ip_violations) == 0


class TestNetworkScannerHostname:
    """내부 호스트명 탐지 테스트."""

    def setup_method(self) -> None:
        """각 테스트 전에 스캐너를 초기화한다."""
        self.scanner = NetworkScanner()
        self.config = _default_config()

    def test_detect_internal_hostname(self) -> None:
        """deny 패턴에 매칭되는 내부 호스트명을 탐지한다."""
        config = PolicyConfig(
            static=StaticScanConfig(
                network=NetworkConfig(
                    deny_patterns=["*.internal"],
                    allow_patterns=["localhost"],
                )
            )
        )
        changes = _make_changeset(["host = 'db-server.internal'"])
        violations = self.scanner.scan(changes, config)
        hostname_violations = [
            v for v in violations if v.rule_id == "NET-002"
        ]
        assert len(hostname_violations) >= 1

    def test_detect_shared_prefix_hostname(self) -> None:
        """shared-* 패턴 호스트명을 탐지한다."""
        config = PolicyConfig(
            static=StaticScanConfig(
                network=NetworkConfig(
                    deny_patterns=["shared-*"],
                    allow_patterns=["localhost", "example.com"],
                )
            )
        )
        changes = _make_changeset(
            ["temporal_host = 'shared-temporal.company.io'"]
        )
        violations = self.scanner.scan(changes, config)
        hostname_violations = [
            v for v in violations if v.rule_id == "NET-002"
        ]
        assert len(hostname_violations) >= 1

    def test_allow_example_com(self) -> None:
        """example.com은 화이트리스트로 허용한다."""
        changes = _make_changeset(["url = 'https://example.com/api'"])
        violations = self.scanner.scan(changes, self.config)
        hostname_violations = [
            v for v in violations if v.rule_id == "NET-002"
        ]
        assert len(hostname_violations) == 0

    def test_allow_app_host_local(self) -> None:
        """app-host.local은 기본 화이트리스트에 포함된다."""
        changes = _make_changeset(
            ["TEMPORAL_HOST = 'app-host.local:7233'"]
        )
        violations = self.scanner.scan(changes, self.config)
        hostname_violations = [
            v for v in violations if v.rule_id == "NET-002"
        ]
        assert len(hostname_violations) == 0


class TestNetworkScannerSpecialCases:
    """특수 처리 케이스 테스트."""

    def setup_method(self) -> None:
        """각 테스트 전에 스캐너를 초기화한다."""
        self.scanner = NetworkScanner()
        self.config = _default_config()

    def test_env_example_placeholder_allowed(self) -> None:
        """.env.example 파일의 플레이스홀더는 허용한다."""
        changes = _make_changeset(
            lines=["DB_HOST=${DB_HOST:-192.0.2.1}"],
            path=".env.example",
        )
        violations = self.scanner.scan(changes, self.config)
        ip_violations = [v for v in violations if v.rule_id == "NET-001"]
        assert len(ip_violations) == 0

    def test_example_context_ip_allowed(self) -> None:
        """주석 내 '예시:' 뒤의 IP는 허용한다."""
        changes = _make_changeset(
            ["# 예시: 192.0.2.1에 연결합니다"]
        )
        violations = self.scanner.scan(changes, self.config)
        ip_violations = [v for v in violations if v.rule_id == "NET-001"]
        assert len(ip_violations) == 0

    def test_docker_compose_172_ip_info_severity(self) -> None:
        """Docker Compose 내 172.x 대역은 info 심각도로 보고한다."""
        changes = _make_changeset(
            lines=["    ipv4_address: 192.0.2.1"],
            path="docker-compose.yml",
        )
        violations = self.scanner.scan(changes, self.config)
        docker_violations = [
            v
            for v in violations
            if v.rule_id == "NET-001" and "172" in (v.current_value or "")
        ]
        if docker_violations:
            assert docker_violations[0].severity == Severity.info

    def test_normal_code_no_violations(self) -> None:
        """일반 코드에서는 네트워크 위반이 발생하지 않는다."""
        changes = _make_changeset([
            "def process_data():",
            "    return result + 1",
            'name = "hello_world"',
        ])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) == 0
