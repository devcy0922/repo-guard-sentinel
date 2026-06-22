"""AssetRegistry & AssetScanner — 사내 자산 블랙리스트/화이트리스트 관리 및 탐지.

YAML 파일에서 블랙리스트/화이트리스트를 로드하고,
코드 변경 내용에서 사내 자산 정보 노출을 탐지합니다.
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field

from sentinel.core.models import ChangeSet, PolicyConfig
from sentinel.core.result import Severity, Violation
from sentinel.scanners.base import BaseScanner

# ──────────────────────────────────────────────
# 기본 블랙리스트/화이트리스트
# ──────────────────────────────────────────────

_DEFAULT_BLACKLIST_HOSTNAMES = [
    "dgx-spark",
    "shared-temporal",
    "shared-service-infra",
]

_DEFAULT_BLACKLIST_IPS = [
    "192.0.2.1",
    "192.0.2.1",
    "192.0.2.1",
]

_DEFAULT_BLACKLIST_TERMS = [
    "gpu-node",
    "app-host",
]

_DEFAULT_WHITELIST_PATTERNS = [
    "example.com",
    "*.example.com",
    "localhost",
    "127.0.0.1",
    "10.0.0.x",
    "app-host.local",
    "example.internal",
]


class AssetRegistry(BaseModel):
    """사내 자산 블랙리스트/화이트리스트 레지스트리.

    YAML 파일에서 로드하거나 기본값으로 초기화하여
    소스 코드 내 사내 자산 정보 노출을 감지합니다.

    Attributes:
        blacklist_hostnames: 차단 대상 호스트명 목록.
        blacklist_ips: 차단 대상 IP 주소 목록.
        blacklist_terms: 차단 대상 일반 용어 목록.
        whitelist_patterns: 허용 패턴 목록 (glob 형식).
    """

    blacklist_hostnames: list[str] = Field(
        default_factory=lambda: list(_DEFAULT_BLACKLIST_HOSTNAMES),
        description="차단 대상 호스트명 목록",
    )
    blacklist_ips: list[str] = Field(
        default_factory=lambda: list(_DEFAULT_BLACKLIST_IPS),
        description="차단 대상 IP 주소 목록",
    )
    blacklist_terms: list[str] = Field(
        default_factory=lambda: list(_DEFAULT_BLACKLIST_TERMS),
        description="차단 대상 일반 용어 목록",
    )
    whitelist_patterns: list[str] = Field(
        default_factory=lambda: list(_DEFAULT_WHITELIST_PATTERNS),
        description="허용 패턴 목록 (glob 형식)",
    )

    @classmethod
    def from_yaml(cls, path: str) -> AssetRegistry:
        """YAML 파일에서 자산 레지스트리를 로드한다.

        YAML 파일 형식 예시::

            blacklist_hostnames:
              - dgx-spark
              - shared-temporal
            blacklist_ips:
              - "192.0.2.1"
            blacklist_terms:
              - gpu-node
            whitelist_patterns:
              - example.com
              - localhost

        Args:
            path: YAML 파일 경로.

        Returns:
            로드된 AssetRegistry 인스턴스.

        Raises:
            FileNotFoundError: YAML 파일이 존재하지 않는 경우.
            ImportError: PyYAML이 설치되지 않은 경우.
        """
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError as exc:
            raise ImportError(
                "AssetRegistry.from_yaml()을 사용하려면 "
                "PyYAML 패키지가 필요합니다: pip install pyyaml"
            ) from exc

        file_path = Path(path)
        if not file_path.exists():
            raise FileNotFoundError(
                f"자산 레지스트리 파일을 찾을 수 없습니다: {path}"
            )

        with open(file_path, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}

        return cls(**data)

    def check(self, value: str) -> Optional[str]:
        """값이 블랙리스트에 매칭되는지 확인한다.

        화이트리스트에 먼저 매칭되면 None을 반환합니다.

        Args:
            value: 검사할 문자열.

        Returns:
            블랙리스트에 매칭되면 매칭된 항목 문자열, 아니면 None.
        """
        # 화이트리스트 우선 확인
        for pattern in self.whitelist_patterns:
            if fnmatch.fnmatch(value, pattern):
                return None

        # 호스트명 블랙리스트
        value_lower = value.lower()
        for hostname in self.blacklist_hostnames:
            if hostname.lower() in value_lower:
                return f"hostname:{hostname}"

        # IP 블랙리스트
        for ip_addr in self.blacklist_ips:
            if ip_addr in value:
                return f"ip:{ip_addr}"

        # 일반 용어 블랙리스트
        for term in self.blacklist_terms:
            if term.lower() in value_lower:
                # 화이트리스트 패턴에 해당 용어가 포함된 경우 제외
                is_whitelisted_context = False
                for wp in self.whitelist_patterns:
                    if term.lower() in wp.lower() and fnmatch.fnmatch(
                        value, wp
                    ):
                        is_whitelisted_context = True
                        break
                if not is_whitelisted_context:
                    return f"term:{term}"

        return None


class AssetScanner(BaseScanner):
    """사내 자산 레지스트리 기반 정보 노출 탐지 스캐너.

    AssetRegistry의 블랙리스트와 매칭되는 문자열을
    추가된 라인에서 탐지합니다.
    """

    SCANNER_NAME = "asset_scanner"

    def __init__(self, registry: AssetRegistry | None = None) -> None:
        """스캐너를 초기화한다.

        Args:
            registry: 사용할 자산 레지스트리. None이면 기본값으로 생성.
        """
        self._registry = registry or AssetRegistry()

    def scan(
        self, changes: ChangeSet, config: PolicyConfig
    ) -> list[Violation]:
        """변경된 파일의 추가 라인에서 사내 자산 정보를 탐지한다.

        ``config.static.asset_registry.registry_path``가 설정되어 있으면
        해당 YAML 파일에서 레지스트리를 로드합니다.

        Args:
            changes: PR/커밋의 변경 집합.
            config: 정책 설정.

        Returns:
            탐지된 자산 정보 노출 위반 목록.
        """
        # 설정에 registry_path가 있으면 YAML에서 로드
        registry = self._registry
        registry_path = config.static.asset_registry.registry_path
        if registry_path:
            try:
                registry = AssetRegistry.from_yaml(registry_path)
            except (FileNotFoundError, ImportError):
                # 파일이 없거나 yaml 미설치 시 기본 레지스트리 사용
                pass

        violations: list[Violation] = []

        for changed_file in changes.files:
            for line in changed_file.added_lines:
                # 라인 전체에서 블랙리스트 매칭 확인
                matched = registry.check(line.content)
                if matched:
                    violations.append(
                        Violation(
                            rule_id="AST-001",
                            severity=Severity.high,
                            title=f"사내 자산 정보 노출: [{matched}]",
                            file=changed_file.path,
                            line=line.line_number,
                            current_value=line.content.strip(),
                            reason=(
                                f"추가된 라인에서 블랙리스트 항목 "
                                f"[{matched}]에 매칭되는 사내 자산 정보가 "
                                f"발견되었습니다."
                            ),
                            source="static",
                        )
                    )

                # 개별 토큰 단위로도 검사 (공백/구분자 기준 분리)
                tokens = self._tokenize(line.content)
                seen_matches: set[str] = {matched} if matched else set()
                for token in tokens:
                    if token == line.content:
                        continue  # 전체 라인은 이미 위에서 검사
                    token_matched = registry.check(token)
                    if token_matched and token_matched not in seen_matches:
                        seen_matches.add(token_matched)
                        violations.append(
                            Violation(
                                rule_id="AST-001",
                                severity=Severity.high,
                                title=f"사내 자산 정보 노출: [{token_matched}]",
                                file=changed_file.path,
                                line=line.line_number,
                                current_value=token,
                                reason=(
                                    f"추가된 라인의 토큰 '{token}'에서 "
                                    f"블랙리스트 항목 [{token_matched}]에 "
                                    f"매칭되는 사내 자산 정보가 발견되었습니다."
                                ),
                                source="static",
                            )
                        )

        return violations

    @staticmethod
    def _tokenize(content: str) -> list[str]:
        """라인 내용을 토큰으로 분리한다.

        공백, 따옴표, 등호, 콜론 등의 구분자를 기준으로 분리합니다.

        Args:
            content: 분리할 라인 내용.

        Returns:
            토큰 문자열 리스트.
        """
        # 공백, 따옴표, =, :, ;, , 등으로 분리
        tokens = re.split(r"""[\s=:;,'"<>(){}[\]]+""", content)
        return [t for t in tokens if len(t) >= 3]  # 너무 짧은 토큰 제외
