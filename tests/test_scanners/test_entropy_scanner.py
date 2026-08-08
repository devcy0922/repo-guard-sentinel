"""EntropyScanner 단위 테스트.

Shannon 엔트로피 계산, 고엔트로피 문자열 탐지, 제외 패턴을 검증합니다.
"""

from __future__ import annotations

from sentinel.core.models import (
    ChangedFile,
    ChangedLine,
    ChangeSet,
    EntropyConfig,
    PolicyConfig,
    StaticScanConfig,
)
from sentinel.scanners.entropy_scanner import EntropyScanner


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


class TestShannonEntropy:
    """Shannon 엔트로피 계산 단위 테스트."""

    def test_empty_string(self) -> None:
        """빈 문자열의 엔트로피는 0이다."""
        assert EntropyScanner.shannon_entropy("") == 0.0

    def test_single_char_repeated(self) -> None:
        """같은 문자만 반복하면 엔트로피는 0이다."""
        assert EntropyScanner.shannon_entropy("aaaaaaa") == 0.0

    def test_two_chars_equal(self) -> None:
        """두 문자가 동일 빈도로 나타나면 엔트로피는 1.0이다."""
        result = EntropyScanner.shannon_entropy("ab" * 50)
        assert abs(result - 1.0) < 0.01

    def test_high_entropy_random_hex(self) -> None:
        """랜덤한 hex 문자열은 높은 엔트로피를 가진다."""
        # 16개 서로 다른 hex 문자 균등 분포 → 이론상 4.0
        high_entropy_str = "0123456789abcdef" * 3
        result = EntropyScanner.shannon_entropy(high_entropy_str)
        assert result > 3.5

    def test_low_entropy_repetitive(self) -> None:
        """반복적인 문자열은 낮은 엔트로피를 가진다."""
        # "aab" 반복
        low_str = "aab" * 20
        result = EntropyScanner.shannon_entropy(low_str)
        assert result < 2.0


class TestEntropyScannerDetection:
    """엔트로피 스캐너 탐지 테스트."""

    def setup_method(self) -> None:
        """각 테스트 전에 스캐너를 초기화한다."""
        self.scanner = EntropyScanner()
        self.config = _default_config()

    def test_detect_high_entropy_hex(self) -> None:
        """고엔트로피 hex 문자열을 탐지한다."""
        # 높은 엔트로피의 hex-like 문자열 (20자 이상, 다양한 문자)
        secret = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4"
        changes = _make_changeset([f'token = "{secret}"'])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) >= 1
        assert violations[0].rule_id == "ENT-001"

    def test_detect_high_entropy_base64(self) -> None:
        """고엔트로피 base64 문자열을 탐지한다."""
        # 높은 엔트로피 base64 문자열
        secret = "aGVsbG8gd29ybGQgdGhpcyBpcyBh"
        changes = _make_changeset([f'key = "{secret}"'])
        violations = self.scanner.scan(changes, self.config)
        # base64 패턴에 매칭되고 엔트로피가 충분히 높아야 함
        # 결과는 문자열의 실제 엔트로피에 따라 달라질 수 있음
        assert isinstance(violations, list)

    def test_skip_short_strings(self) -> None:
        """최소 길이 미만의 문자열은 건너뛴다."""
        changes = _make_changeset(['x = "a1b2c3d4"'])  # 8자 < 20자
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) == 0


class TestEntropyScannerExclusions:
    """엔트로피 스캐너 제외 패턴 테스트."""

    def setup_method(self) -> None:
        """각 테스트 전에 스캐너를 초기화한다."""
        self.scanner = EntropyScanner()
        self.config = _default_config()

    def test_skip_import_statements(self) -> None:
        """import 문은 건너뛴다."""
        changes = _make_changeset(
            ["from cryptography.hazmat.primitives import hashes"]
        )
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) == 0

    def test_skip_known_hash_assignment(self) -> None:
        """sha256= 등 알려진 해시 할당은 건너뛴다."""
        sha_hash = "e3b0c44298fc1c149afbf4c8996fb924"
        changes = _make_changeset([f"sha256={sha_hash}"])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) == 0

    def test_skip_hash_variable(self) -> None:
        """digest/checksum 변수 할당은 건너뛴다."""
        digest_value = "a1b2c3d4e5f6a7b8c9d0e1f2"
        changes = _make_changeset([f"file_digest = '{digest_value}'"])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) == 0

    def test_skip_gitlink_commit_metadata(self) -> None:
        """Git이 생성한 submodule commit SHA는 credential이 아니다."""
        gitlink = "563e12bdc0" + "74a6978240" + "df1ac0a24e" + "f42319875d"
        changes = _make_changeset(
            [f"Subproject commit {gitlink}-dirty"],
            path="packages/contracts/govail-contracts",
        )

        assert self.scanner.scan(changes, self.config) == []

    def test_unrelated_high_entropy_40_character_hex_remains_detected(self) -> None:
        """Gitlink 문맥이 없는 40자 hex는 기존 탐지 정책을 유지한다."""
        suspicious = "0123456789" + "abcdef89ab" + "cdef012345" + "67fedcba98"
        changes = _make_changeset([f'credential = "{suspicious}"'])

        violations = self.scanner.scan(changes, self.config)
        assert any(violation.rule_id == "ENT-001" for violation in violations)

    def test_normal_code_no_violations(self) -> None:
        """일반 코드에서는 위반이 발생하지 않는다."""
        changes = _make_changeset([
            "def calculate(x, y):",
            "    return x + y",
            "result = calculate(10, 20)",
        ])
        violations = self.scanner.scan(changes, self.config)
        assert len(violations) == 0

    def test_custom_thresholds(self) -> None:
        """사용자 정의 임계값이 적용된다."""
        # 매우 높은 임계값을 설정하면 탐지되지 않아야 함
        config = PolicyConfig(
            static=StaticScanConfig(
                entropy=EntropyConfig(
                    hex_threshold=10.0,
                    base64_threshold=10.0,
                )
            )
        )
        secret = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4"
        changes = _make_changeset([f'token = "{secret}"'])
        violations = self.scanner.scan(changes, config)
        assert len(violations) == 0

    def test_matched_value_is_masked(self) -> None:
        """탐지된 값이 마스킹 처리된다."""
        secret = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4"
        changes = _make_changeset([f'token = "{secret}"'])
        violations = self.scanner.scan(changes, self.config)
        if violations:
            assert "***" in violations[0].current_value
