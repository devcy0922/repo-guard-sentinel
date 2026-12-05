"""스캐너 모듈이 공유하는 입력 데이터 모델.

ChangeSet: PR/커밋에서 변경된 파일·라인 정보를 표현.
PolicyConfig: 정적 스캔 정책 설정을 표현.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

# ──────────────────────────────────────────────
# ChangeSet 관련 모델
# ──────────────────────────────────────────────


class ChangedLine(BaseModel):
    """변경된 단일 라인."""

    line_number: int = Field(..., description="파일 내 줄 번호 (1-based)")
    content: str = Field(..., description="라인 내용")


class ChangedFile(BaseModel):
    """변경된 단일 파일."""

    path: str = Field(..., description="파일 경로 (레포 루트 기준 상대경로)")
    added_lines: list[ChangedLine] = Field(default_factory=list, description="추가된 라인 목록")
    deleted_lines: list[ChangedLine] = Field(default_factory=list, description="삭제된 라인 목록")


class ChangeSet(BaseModel):
    """PR 또는 커밋의 전체 변경 집합."""

    files: list[ChangedFile] = Field(default_factory=list, description="변경된 파일 목록")


# ──────────────────────────────────────────────
# PolicyConfig 관련 모델
# ──────────────────────────────────────────────


class SecretPatternsConfig(BaseModel):
    """시크릿 스캐너 추가 패턴 설정."""

    patterns: list[str] = Field(
        default_factory=list,
        description="추가 정규식 패턴 목록",
    )


class SecretsConfig(BaseModel):
    """시크릿 스캐너 설정."""

    secrets: SecretPatternsConfig = Field(default_factory=SecretPatternsConfig)


class NetworkConfig(BaseModel):
    """네트워크 스캐너 설정."""

    deny_patterns: list[str] = Field(
        default_factory=lambda: ["*.internal", "*.local", "shared-*", "dgx-*"],
        description="차단할 호스트명 glob 패턴 목록",
    )
    allow_patterns: list[str] = Field(
        default_factory=lambda: [
            "localhost",
            "127.0.0.1",
            "example.com",
            "*.example.com",
            "10.0.0.x",
            "app-host.local",
            "example.internal",
        ],
        description="허용할 호스트명/IP glob 패턴 목록",
    )


class EntropyConfig(BaseModel):
    """엔트로피 스캐너 설정."""

    hex_threshold: float = Field(3.5, description="Hex 문자열 엔트로피 임계값")
    base64_threshold: float = Field(4.5, description="Base64 문자열 엔트로피 임계값")
    min_length: int = Field(20, description="분석 대상 최소 문자열 길이")


class AssetRegistryConfig(BaseModel):
    """자산 레지스트리 설정."""

    registry_path: str | None = Field(None, description="자산 레지스트리 YAML 파일 경로")


class GitleaksConfig(BaseModel):
    """gitleaks 래퍼 스캐너 설정."""

    enabled: bool = Field(default=True, description="gitleaks 우선 사용 여부")
    binary: str = Field(default="gitleaks", description="gitleaks 바이너리 경로/이름")
    timeout_s: int = Field(default=30, description="실행 시간 제한(초)")


class StaticScanConfig(BaseModel):
    """정적 스캔 전체 설정."""

    secrets: SecretPatternsConfig = Field(default_factory=SecretPatternsConfig)
    gitleaks: GitleaksConfig = Field(default_factory=GitleaksConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    entropy: EntropyConfig = Field(default_factory=EntropyConfig)
    asset_registry: AssetRegistryConfig = Field(default_factory=AssetRegistryConfig)


class PolicyConfig(BaseModel):
    """전체 정책 설정 (정적 스캔 포함)."""

    static: StaticScanConfig = Field(default_factory=StaticScanConfig)
