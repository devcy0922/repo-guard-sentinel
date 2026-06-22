"""API 요청/응답 Pydantic 스키마.

Sentinel API의 모든 요청 바디 및 응답 모델을 정의합니다.
"""

from typing import Literal, Optional

from pydantic import BaseModel, Field


# ──────────────────────────────────────────────
# 요청 스키마
# ──────────────────────────────────────────────


class ScanRequest(BaseModel):
    """코드 스캔 요청 모델.

    workspace 경로 또는 diff 텍스트 중 하나 이상을 제공해야 합니다.
    """

    workspace: Optional[str] = Field(
        default=None,
        description="스캔 대상 워크스페이스 경로 (로컬 파일시스템)",
    )
    diff: Optional[str] = Field(
        default=None,
        description="직접 전달할 diff 텍스트 (git diff 출력)",
    )
    repo: Optional[str] = Field(
        default=None,
        description="레포지토리 식별자 (예: org/repo-name)",
    )
    mode: Literal["static", "llm", "full"] = Field(
        default="full",
        description="스캔 모드: static(정적만), llm(LLM만), full(정적+LLM)",
    )
    auto_fix: bool = Field(
        default=True,
        description="위반 발견 시 자동 수정안 생성 여부",
    )
    policy_override: Optional[dict] = Field(
        default=None,
        description="기본 정책을 오버라이드할 정책 딕셔너리",
    )
    design_docs: Optional[list[str]] = Field(
        default=None,
        description="설계문서 내용 직접 전달 (LLM 컨텍스트에 포함)",
    )


# ──────────────────────────────────────────────
# 응답 스키마
# ──────────────────────────────────────────────


class ViolationDetail(BaseModel):
    """개별 위반 사항 상세 정보."""

    rule: str = Field(description="위반된 규칙 식별자")
    severity: str = Field(description="심각도: critical, warning, info")
    file: Optional[str] = Field(default=None, description="위반 파일 경로")
    line: Optional[int] = Field(default=None, description="위반 줄 번호")
    description: str = Field(description="위반 설명")
    suggestion: Optional[str] = Field(default=None, description="수정 제안")


class FixSuggestion(BaseModel):
    """자동 수정 제안."""

    file: str = Field(description="수정 대상 파일")
    line: Optional[int] = Field(default=None, description="수정 대상 줄")
    original: Optional[str] = Field(default=None, description="원본 코드")
    replacement: str = Field(description="대체 코드 또는 수정 지시")
    reason: str = Field(description="수정 사유")


class ScanStats(BaseModel):
    """스캔 통계 정보."""

    files_scanned: int = Field(default=0, description="스캔된 파일 수")
    violations_found: int = Field(default=0, description="발견된 위반 수")
    critical_count: int = Field(default=0, description="심각(critical) 위반 수")
    warning_count: int = Field(default=0, description="경고(warning) 수")
    scan_duration_ms: float = Field(default=0.0, description="스캔 소요 시간 (밀리초)")
    mode: str = Field(default="full", description="실행된 스캔 모드")


class ScanResponse(BaseModel):
    """코드 스캔 응답 모델."""

    verdict: str = Field(
        description="최종 판정: safe, warn, block",
    )
    violations: list[ViolationDetail] = Field(
        default_factory=list,
        description="발견된 위반 사항 목록",
    )
    fixes: Optional[list[FixSuggestion]] = Field(
        default=None,
        description="자동 수정 제안 목록 (auto_fix 활성화 시)",
    )
    report: str = Field(
        default="",
        description="사람이 읽을 수 있는 마크다운 리포트",
    )
    stats: ScanStats = Field(
        default_factory=ScanStats,
        description="스캔 통계",
    )


class AsyncScanResponse(BaseModel):
    """비동기 스캔 응답 모델 (Phase 2용)."""

    task_id: str = Field(description="비동기 작업 고유 ID")
    status: str = Field(
        default="pending",
        description="작업 상태: pending, running, completed, failed",
    )


class HealthResponse(BaseModel):
    """서비스 헬스체크 응답 모델."""

    status: str = Field(description="서비스 상태: healthy, degraded, unhealthy")
    version: str = Field(description="Sentinel 버전")
    llm_provider: str = Field(description="현재 활성 LLM 프로바이더 이름")
