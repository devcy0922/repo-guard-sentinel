"""EntropyScanner — 고엔트로피 문자열(잠재적 시크릿) 탐지 스캐너.

Shannon 엔트로피를 계산하여 임계값을 초과하는 Hex/Base64 문자열을
탐지합니다. import문, URL 경로, 알려진 해시 패턴 등은 제외합니다.
"""

from __future__ import annotations

import math
import re
from collections import Counter

from sentinel.core.models import ChangeSet, PolicyConfig
from sentinel.core.result import Severity, Violation
from sentinel.scanners.base import BaseScanner

# ──────────────────────────────────────────────
# 토큰 추출 정규식
# ──────────────────────────────────────────────

# Hex 문자열 (연속된 16진수)
_RE_HEX_STRING = re.compile(r"\b[0-9a-fA-F]{20,}\b")

# Base64 문자열 (= 패딩 포함 가능)
_RE_BASE64_STRING = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,3}\b")

# ──────────────────────────────────────────────
# 제외 패턴
# ──────────────────────────────────────────────

# import/from 문
_RE_IMPORT = re.compile(r"^\s*(?:from|import)\s+")

# URL 경로
_RE_URL_PATH = re.compile(r"https?://\S+")

# 알려진 해시 패턴 (sha256=, sha512=, md5= 접두사)
_RE_KNOWN_HASH = re.compile(
    r"(?:sha256|sha512|sha384|sha1|md5|blake2[bs])\s*[:=]\s*",
    re.IGNORECASE,
)

# 변수명에 hash/digest/checksum이 포함된 할당
_RE_HASH_VARIABLE = re.compile(
    r"(?:hash|digest|checksum|fingerprint|integrity)\s*[=:]\s*",
    re.IGNORECASE,
)

# CSS/HTML 색상 코드
_RE_COLOR_CODE = re.compile(r"#[0-9a-fA-F]{6}\b")

# UUID 패턴
_RE_UUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

# Git이 submodule/gitlink 상태를 표현할 때 생성하는 고정 문법.
_RE_GITLINK_COMMIT_LINE = re.compile(
    r"^Subproject commit [0-9a-f]{40}(?:-dirty)?$"
)


class EntropyScanner(BaseScanner):
    """Shannon 엔트로피 기반 고엔트로피 문자열 탐지 스캐너.

    추가된 라인에서 Hex 및 Base64 형태의 문자열을 추출한 뒤,
    Shannon 엔트로피가 임계값을 초과하면 잠재적 시크릿으로 보고합니다.

    기본 임계값:
        - Hex 문자열: 3.5
        - Base64 문자열: 4.5

    제외 대상:
        - ``import`` / ``from`` 문
        - URL 경로 내 문자열
        - 알려진 해시 할당 (``sha256=``, ``md5=`` 등)
        - CSS 색상 코드, UUID
    """

    SCANNER_NAME = "entropy_scanner"

    def scan(
        self, changes: ChangeSet, config: PolicyConfig
    ) -> list[Violation]:
        """변경된 파일의 추가 라인에서 고엔트로피 문자열을 탐지한다.

        Args:
            changes: PR/커밋의 변경 집합.
            config: 정책 설정.

        Returns:
            탐지된 고엔트로피 위반 목록.
        """
        violations: list[Violation] = []
        entropy_cfg = config.static.entropy
        hex_threshold = entropy_cfg.hex_threshold
        base64_threshold = entropy_cfg.base64_threshold
        min_length = entropy_cfg.min_length

        for changed_file in changes.files:
            for line in changed_file.added_lines:
                content = line.content

                # 제외 대상 라인 건너뛰기
                if self._should_skip_line(content):
                    continue

                # Hex 문자열 검사
                for match in _RE_HEX_STRING.finditer(content):
                    token = match.group(0)
                    if len(token) < min_length:
                        continue
                    if self._is_excluded_token(content, token, match.start()):
                        continue
                    entropy = self.shannon_entropy(token)
                    if entropy > hex_threshold:
                        violations.append(
                            self._build_violation(
                                file_path=changed_file.path,
                                line_number=line.line_number,
                                token=token,
                                entropy=entropy,
                                string_type="Hex",
                                threshold=hex_threshold,
                            )
                        )

                # Base64 문자열 검사 (Hex와 겹치지 않는 것만)
                for match in _RE_BASE64_STRING.finditer(content):
                    token = match.group(0)
                    if len(token) < min_length:
                        continue
                    # 순수 hex인 경우 이미 위에서 처리됨
                    if _RE_HEX_STRING.fullmatch(token):
                        continue
                    if self._is_excluded_token(content, token, match.start()):
                        continue
                    entropy = self.shannon_entropy(token)
                    if entropy > base64_threshold:
                        violations.append(
                            self._build_violation(
                                file_path=changed_file.path,
                                line_number=line.line_number,
                                token=token,
                                entropy=entropy,
                                string_type="Base64",
                                threshold=base64_threshold,
                            )
                        )

        return violations

    # ── 엔트로피 계산 ────────────────────────────

    @staticmethod
    def shannon_entropy(data: str) -> float:
        """문자열의 Shannon 엔트로피를 계산한다.

        Args:
            data: 분석 대상 문자열.

        Returns:
            Shannon 엔트로피 값 (bits).
        """
        if not data:
            return 0.0

        counts = Counter(data)
        length = len(data)
        entropy = 0.0

        for count in counts.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    # ── 내부 헬퍼 ────────────────────────────────

    @staticmethod
    def _should_skip_line(content: str) -> bool:
        """라인 전체를 건너뛰어야 하는지 확인한다.

        Args:
            content: 라인 내용.

        Returns:
            건너뛰어야 하면 True.
        """
        stripped = content.strip()
        return bool(
            _RE_IMPORT.match(content)
            or _RE_GITLINK_COMMIT_LINE.fullmatch(stripped)
        )

    @staticmethod
    def _is_excluded_token(
        content: str, token: str, token_start: int
    ) -> bool:
        """토큰이 제외 대상인지 확인한다.

        Args:
            content: 전체 라인 내용.
            token: 검사할 토큰.
            token_start: 토큰의 시작 위치.

        Returns:
            제외 대상이면 True.
        """
        # URL 내부의 토큰
        for url_match in _RE_URL_PATH.finditer(content):
            url_start = url_match.start()
            url_end = url_match.end()
            if url_start <= token_start < url_end:
                return True

        # 알려진 해시 할당 뒤의 토큰
        prefix = content[:token_start]
        if _RE_KNOWN_HASH.search(prefix):
            return True

        # 해시 관련 변수 할당
        if _RE_HASH_VARIABLE.search(prefix):
            return True

        # CSS 색상 코드
        for color_match in _RE_COLOR_CODE.finditer(content):
            if token in color_match.group(0):
                return True

        # UUID 패턴의 일부
        for uuid_match in _RE_UUID.finditer(content):
            uuid_start = uuid_match.start()
            uuid_end = uuid_match.end()
            if uuid_start <= token_start < uuid_end:
                return True

        return False

    def _build_violation(
        self,
        *,
        file_path: str,
        line_number: int,
        token: str,
        entropy: float,
        string_type: str,
        threshold: float,
    ) -> Violation:
        """엔트로피 위반 객체를 생성한다.

        Args:
            file_path: 파일 경로.
            line_number: 줄 번호.
            token: 탐지된 토큰.
            entropy: 계산된 엔트로피 값.
            string_type: 문자열 유형 (Hex/Base64).
            threshold: 초과한 임계값.

        Returns:
            Violation 인스턴스.
        """
        # 토큰 마스킹: 앞 6자만 노출
        masked = token[:6] + "***" if len(token) > 6 else "***"
        return Violation(
            rule_id="ENT-001",
            severity=Severity.medium,
            title=(
                f"고엔트로피 {string_type} 문자열 탐지 "
                f"(엔트로피: {entropy:.2f}, 임계값: {threshold})"
            ),
            file=file_path,
            line=line_number,
            current_value=masked,
            reason=(
                f"추가된 라인에서 Shannon 엔트로피 {entropy:.2f}의 "
                f"{string_type} 문자열이 발견되었습니다 "
                f"(임계값: {threshold}). 잠재적 시크릿일 수 있습니다."
            ),
            source="static",
        )
