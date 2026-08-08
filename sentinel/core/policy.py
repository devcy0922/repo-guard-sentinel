"""
sentinel.yaml 정책 파일 파서.

워크스페이스에 위치한 sentinel.yaml 파일을 로드하여
보안 검사 규칙, LLM 설정, 스캔 범위 등의 정책을 제공합니다.
환경변수 치환(${VAR_NAME} 패턴)을 지원합니다.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

# ── 환경변수 치환 정규식 ─────────────────────────────────────
_ENV_VAR_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}")


def _substitute_env_vars(value: str) -> str:
    """문자열 내 ${VAR_NAME} 또는 ${VAR_NAME:-default} 패턴을 환경변수 값으로 치환합니다.

    Args:
        value: 환경변수 참조가 포함된 원본 문자열.

    Returns:
        환경변수가 치환된 결과 문자열.
    """

    def _replace(match: re.Match[str]) -> str:
        var_name = match.group(1)
        default = match.group(2) if match.group(2) is not None else ""
        return os.environ.get(var_name, default)

    return _ENV_VAR_PATTERN.sub(_replace, value)


def _deep_substitute(obj: object) -> object:
    """딕셔너리/리스트를 재귀적으로 순회하며 모든 문자열 값의 환경변수를 치환합니다.

    Args:
        obj: 치환 대상 객체 (dict, list, str 등).

    Returns:
        환경변수가 치환된 객체.
    """
    if isinstance(obj, str):
        return _substitute_env_vars(obj)
    if isinstance(obj, dict):
        return {k: _deep_substitute(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_deep_substitute(item) for item in obj]
    return obj


# ── 정책 모델 ────────────────────────────────────────────────


class NetworkPolicy(BaseModel):
    """네트워크 관련 정적 검사 정책.

    사설 IP, 내부 호스트명 등의 네트워크 정보 유출을 탐지합니다.
    """

    enabled: bool = True
    deny_private_ip: bool = True
    deny_patterns: list[str] = Field(default_factory=list)
    allow_patterns: list[str] = Field(default_factory=list)


class SecretsPolicy(BaseModel):
    """비밀 정보 탐지 정책.

    API 키, 비밀번호, 토큰 등의 민감 정보 패턴을 정의합니다.
    """

    enabled: bool = True
    patterns: list[str] = Field(
        default_factory=lambda: [
            r"(?i)(api[_-]?key|secret|token|password|passwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
            r"(?i)bearer\s+[a-zA-Z0-9\-_.]{20,}",
            r"-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----",
            r"ghp_[a-zA-Z0-9]{36}",
            r"sk-[a-zA-Z0-9]{32,}",
        ]
    )


class AssetsPolicy(BaseModel):
    """자산 관리 정책.

    내부 자산 목록 파일 경로를 지정합니다.
    """

    file: Optional[str] = None


class EntropyPolicy(BaseModel):
    """엔트로피 검사 정책."""
    enabled: bool = True
    hex_threshold: float = 3.0
    base64_threshold: float = 4.5
    min_length: int = 20


class AssetRegistryPolicy(BaseModel):
    """자산 레지스트리 검사 정책."""
    enabled: bool = True
    registry_path: Optional[str] = "config/assets/internal_assets.yaml"


class StaticPolicy(BaseModel):
    """정적 분석 정책 그룹.

    네트워크, 비밀 정보, 자산 관련 정적 검사 규칙을 통합합니다.
    """

    network: NetworkPolicy = Field(default_factory=NetworkPolicy)
    secrets: SecretsPolicy = Field(default_factory=SecretsPolicy)
    assets: AssetsPolicy = Field(default_factory=AssetsPolicy)
    entropy: EntropyPolicy = Field(default_factory=EntropyPolicy)
    asset_registry: AssetRegistryPolicy = Field(default_factory=AssetRegistryPolicy)


class LlmPolicy(BaseModel):
    """LLM 기반 검토 정책.

    LLM 프로바이더를 통한 코드 리뷰 활성화 여부를 제어합니다.
    """

    enabled: bool = False
    provider: Optional[str] = None


class LogicAnalysisPolicy(BaseModel):
    """설계 논리 분석 정책.

    설계 문서와 규칙 기반의 구조적 검증을 수행합니다.
    """

    enabled: bool = False
    design_docs: list[str] = Field(default_factory=list)
    rules: list[str] = Field(default_factory=list)


class FeedbackPolicy(BaseModel):
    """피드백 및 자동 수정 정책.

    위반 사항 발견 시 자동 수정 제안 및 재시도 설정을 관리합니다.
    """

    auto_fix: bool = False
    format: str = "markdown"
    max_retries: int = 3


class ScanPolicy(BaseModel):
    """스캔 범위 정책.

    포함/제외 glob 패턴으로 검사 대상 파일 범위를 제어합니다.
    """

    include: list[str] = Field(default_factory=lambda: ["**/*"])
    exclude: list[str] = Field(
        default_factory=lambda: [
            ".git/**",
            "node_modules/**",
            "__pycache__/**",
            "*.pyc",
            ".venv/**",
            "target/**",
        ]
    )


class ProjectInfo(BaseModel):
    """프로젝트 기본 정보.

    프로젝트명과 공개 수준(public/private/internal)을 정의합니다.
    """

    name: str = "unknown"
    type: str = "private"


class PolicyConfig(BaseModel):
    """Sentinel 전체 정책 설정 모델.

    sentinel.yaml 파일의 최상위 구조를 표현합니다.
    프로젝트 정보, 정적 검사, LLM 검토, 설계 분석, 피드백, 스캔 범위를 포함합니다.
    """

    project: ProjectInfo = Field(default_factory=ProjectInfo)
    static: StaticPolicy = Field(default_factory=StaticPolicy)
    llm: LlmPolicy = Field(default_factory=LlmPolicy)
    logic_analysis: LogicAnalysisPolicy = Field(default_factory=LogicAnalysisPolicy)
    feedback: FeedbackPolicy = Field(default_factory=FeedbackPolicy)
    scan: ScanPolicy = Field(default_factory=ScanPolicy)


# ── 정책 로드 함수 ───────────────────────────────────────────


def load_policy(
    workspace: str,
    policy_filename: str = "sentinel.yaml",
) -> PolicyConfig:
    """워크스페이스에서 sentinel.yaml 정책 파일을 로드합니다.

    지정된 워크스페이스 경로에서 정책 파일을 찾아 파싱하고,
    환경변수 치환을 적용하여 PolicyConfig 인스턴스를 반환합니다.
    파일이 존재하지 않으면 기본 정책을 반환합니다.

    Args:
        workspace: 워크스페이스 절대 경로.
        policy_filename: 정책 파일명 (기본: sentinel.yaml).

    Returns:
        PolicyConfig: 파싱된 정책 설정 인스턴스.
    """
    policy_path = Path(workspace) / policy_filename

    if not policy_path.exists():
        logger.info(
            "정책 파일을 찾을 수 없습니다: %s — 기본 정책을 사용합니다.", policy_path
        )
        return PolicyConfig()

    try:
        raw_text = policy_path.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text)

        if not isinstance(raw_data, dict):
            logger.warning(
                "정책 파일이 올바른 YAML 딕셔너리가 아닙니다: %s — 기본 정책을 사용합니다.",
                policy_path,
            )
            return PolicyConfig()

        # 환경변수 치환 적용
        substituted = _deep_substitute(raw_data)

        return PolicyConfig.model_validate(substituted)

    except yaml.YAMLError as exc:
        logger.error("정책 파일 파싱 오류: %s — %s", policy_path, exc)
        return PolicyConfig()
    except Exception as exc:
        logger.error("정책 파일 로드 중 예기치 않은 오류: %s — %s", policy_path, exc)
        return PolicyConfig()
