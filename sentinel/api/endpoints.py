"""Sentinel API 엔드포인트 라우터.

코드 스캔, 정책 관리, 비동기 작업 조회 등
핵심 API 엔드포인트를 제공합니다.
"""

import logging
import time
import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse

from sentinel.api.models import (
    AsyncScanResponse,
    FixSuggestion,
    ScanRequest,
    ScanResponse,
    ScanStats,
    ViolationDetail,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["sentinel"])


# ──────────────────────────────────────────────
# 스캔 엔드포인트
# ──────────────────────────────────────────────


@router.post("/scan", response_model=ScanResponse, summary="코드 스캔 실행")
async def scan_code(request: ScanRequest) -> ScanResponse:
    """코드 변경 사항을 스캔하여 보안 위반 및 설계 이탈을 검출합니다.

    워크스페이스 경로 또는 diff 텍스트를 기반으로 정적 분석 및
    (선택적) LLM 기반 분석을 수행합니다.

    Args:
        request: 스캔 요청 파라미터.

    Returns:
        스캔 결과 (판정, 위반 목록, 수정 제안, 리포트).
    """
    start_time = time.monotonic()

    # 입력 검증: workspace 또는 diff 중 하나는 필수
    if not request.workspace and not request.diff:
        raise HTTPException(
            status_code=422,
            detail="workspace 경로 또는 diff 텍스트 중 하나를 제공해야 합니다.",
        )

    diff_text = request.diff or ""
    violations: list[ViolationDetail] = []
    fixes: list[FixSuggestion] = []

    # --- 워크스페이스 모드: 로컬 경로에서 diff 및 정책 로드 ---
    if request.workspace:
        workspace_path = Path(request.workspace)
        if not workspace_path.exists():
            raise HTTPException(
                status_code=404,
                detail=f"워크스페이스 경로를 찾을 수 없습니다: {request.workspace}",
            )

        logger.info("워크스페이스 스캔 시작: %s", request.workspace)
        # TODO: workspace에서 sentinel.yaml 로드 및 diff 추출 (core 모듈 연동)
        # policy = load_workspace_policy(workspace_path)
        # diff_text = extract_workspace_diff(workspace_path)

    # --- 정적 스캔 실행 ---
    if request.mode in ("static", "full"):
        logger.info("정적 스캔 실행 (모드: %s)", request.mode)
        static_violations = await _run_static_scan(diff_text, request.policy_override)
        violations.extend(static_violations)

    # --- LLM 분석 실행 (MVP에서는 placeholder) ---
    if request.mode in ("llm", "full"):
        logger.info("LLM 분석 모드 (현재 MVP: placeholder)")
        # TODO: Phase 2에서 LLM 프로바이더 호출 구현
        # llm_violations = await _run_llm_analysis(diff_text, request.design_docs)
        # violations.extend(llm_violations)

    # --- 자동 수정안 생성 ---
    if request.auto_fix and violations:
        fixes = _generate_fixes(violations)

    # --- 최종 판정 결정 ---
    verdict = _determine_verdict(violations)

    # --- 통계 계산 ---
    elapsed_ms = (time.monotonic() - start_time) * 1000
    stats = ScanStats(
        files_scanned=_count_files_in_diff(diff_text),
        violations_found=len(violations),
        critical_count=sum(1 for v in violations if v.severity == "critical"),
        warning_count=sum(1 for v in violations if v.severity == "warning"),
        scan_duration_ms=round(elapsed_ms, 2),
        mode=request.mode,
    )

    # --- 마크다운 리포트 생성 ---
    report = _build_report(verdict, violations, stats)

    logger.info(
        "스캔 완료: verdict=%s, violations=%d, duration=%.1fms",
        verdict,
        len(violations),
        elapsed_ms,
    )

    return ScanResponse(
        verdict=verdict,
        violations=violations,
        fixes=fixes if fixes else None,
        report=report,
        stats=stats,
    )


@router.post(
    "/scan/diff",
    response_model=ScanResponse,
    summary="Diff 직접 스캔",
)
async def scan_diff(request: ScanRequest) -> ScanResponse:
    """diff 텍스트를 직접 전송하여 스캔합니다.

    workspace 없이 diff만으로 분석하는 전용 엔드포인트입니다.
    내부적으로 /scan과 동일한 로직을 실행합니다.

    Args:
        request: 스캔 요청 (diff 필드 필수).

    Returns:
        스캔 결과.
    """
    if not request.diff:
        raise HTTPException(
            status_code=422,
            detail="diff 텍스트가 필요합니다.",
        )

    # workspace 없이 강제로 스캔 실행
    request.workspace = None
    return await scan_code(request)


# ──────────────────────────────────────────────
# 비동기 작업 조회 (Phase 2 placeholder)
# ──────────────────────────────────────────────


@router.get(
    "/scan/{task_id}",
    response_model=AsyncScanResponse,
    summary="비동기 스캔 결과 조회",
)
async def get_scan_result(task_id: str) -> AsyncScanResponse:
    """비동기 스캔 작업의 상태 및 결과를 조회합니다.

    Phase 2에서 Temporal 워커 기반 비동기 스캔이 구현되면
    실제 작업 상태를 반환합니다.

    Args:
        task_id: 비동기 작업 ID.

    Returns:
        작업 상태 정보.
    """
    # TODO: Phase 2에서 Temporal 워크플로우 상태 조회 구현
    logger.info("비동기 스캔 결과 조회: task_id=%s (placeholder)", task_id)
    return AsyncScanResponse(
        task_id=task_id,
        status="pending",
    )


# ──────────────────────────────────────────────
# 정책 템플릿 다운로드
# ──────────────────────────────────────────────


@router.get(
    "/policies/{policy_type}",
    summary="정책 템플릿 다운로드",
)
async def get_policy_template(policy_type: str) -> JSONResponse:
    """정책 템플릿을 다운로드합니다.

    프로젝트에 적용할 수 있는 기본/퍼블릭/프라이빗 정책 YAML을
    JSON 응답으로 반환합니다.

    Args:
        policy_type: 정책 유형 (default, public, private).

    Returns:
        정책 파일 내용.
    """
    # 정책 파일 매핑
    policy_files = {
        "default": "config/sentinel.default.yaml",
        "public": "config/sentinel.public.yaml",
        "private": "config/sentinel.default.yaml",  # private은 default 기반
    }

    if policy_type not in policy_files:
        raise HTTPException(
            status_code=404,
            detail=f"알 수 없는 정책 유형입니다: {policy_type}. "
            f"사용 가능: {', '.join(policy_files.keys())}",
        )

    # 정책 파일 경로 (앱 루트 기준)
    config_path = Path(__file__).parent.parent.parent / policy_files[policy_type]

    if not config_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"정책 파일을 찾을 수 없습니다: {policy_type}",
        )

    content = config_path.read_text(encoding="utf-8")
    return JSONResponse(
        content={
            "policy_type": policy_type,
            "content": content,
            "format": "yaml",
        }
    )


# ──────────────────────────────────────────────
# 내부 헬퍼 함수
# ──────────────────────────────────────────────


async def _run_static_scan(
    diff_text: str,
    policy_override: Optional[dict] = None,
) -> list[ViolationDetail]:
    """정적 스캔을 실행합니다.

    Args:
        diff_text: 분석 대상 diff 텍스트.
        policy_override: 정책 오버라이드.

    Returns:
        발견된 위반 사항 목록.
    """
    violations: list[ViolationDetail] = []

    if not diff_text:
        return violations

    # TODO: scanners 모듈 연동 (secret_scanner, ip_scanner 등)
    # 현재는 간단한 패턴 매칭으로 MVP 구현
    lines = diff_text.split("\n")
    current_file = "unknown"

    for line_num, line in enumerate(lines, 1):
        # diff 헤더에서 파일명 추출
        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue

        # 추가된 라인만 검사 (- 라인은 제거이므로 무시)
        if not line.startswith("+") or line.startswith("+++"):
            continue

        content = line[1:]  # '+' 접두사 제거

        # 시크릿 패턴 간이 검사
        secret_patterns = [
            ("API_KEY", "api_key", "API 키 하드코딩 의심"),
            ("SECRET", "secret_key", "시크릿 키 하드코딩 의심"),
            ("PASSWORD", "password", "비밀번호 하드코딩 의심"),
            ("PRIVATE_KEY", "private_key", "개인 키 하드코딩 의심"),
        ]

        for keyword, rule_id, desc in secret_patterns:
            if keyword.lower() in content.lower() and "=" in content:
                # 환경변수 참조(os.environ, env 등)는 제외
                if any(
                    safe in content.lower()
                    for safe in ["os.environ", "getenv", "${", "env("]
                ):
                    continue

                violations.append(
                    ViolationDetail(
                        rule=rule_id,
                        severity="critical",
                        file=current_file,
                        line=line_num,
                        description=f"{desc}: {content.strip()[:80]}",
                        suggestion="환경변수 또는 시크릿 매니저를 통해 관리하세요.",
                    )
                )

    return violations


def _generate_fixes(violations: list[ViolationDetail]) -> list[FixSuggestion]:
    """위반 사항에 대한 자동 수정 제안을 생성합니다.

    Args:
        violations: 위반 사항 목록.

    Returns:
        수정 제안 목록.
    """
    fixes: list[FixSuggestion] = []

    for v in violations:
        if v.rule in ("api_key", "secret_key", "password", "private_key"):
            fixes.append(
                FixSuggestion(
                    file=v.file or "unknown",
                    line=v.line,
                    original=None,
                    replacement='os.environ.get("ENV_VAR_NAME")',
                    reason=f"하드코딩된 {v.rule}를 환경변수로 대체합니다.",
                )
            )
        elif v.suggestion:
            fixes.append(
                FixSuggestion(
                    file=v.file or "unknown",
                    line=v.line,
                    original=None,
                    replacement=v.suggestion,
                    reason=v.description,
                )
            )

    return fixes


def _determine_verdict(violations: list[ViolationDetail]) -> str:
    """위반 사항 목록을 기반으로 최종 판정을 결정합니다.

    Args:
        violations: 위반 사항 목록.

    Returns:
        "safe", "warn", 또는 "block".
    """
    if not violations:
        return "safe"

    if any(v.severity == "critical" for v in violations):
        return "block"

    if any(v.severity == "warning" for v in violations):
        return "warn"

    return "safe"


def _count_files_in_diff(diff_text: str) -> int:
    """diff 텍스트에서 변경된 파일 수를 계산합니다.

    Args:
        diff_text: diff 텍스트.

    Returns:
        변경된 파일 수.
    """
    if not diff_text:
        return 0
    return sum(1 for line in diff_text.split("\n") if line.startswith("+++ b/"))


def _build_report(
    verdict: str,
    violations: list[ViolationDetail],
    stats: ScanStats,
) -> str:
    """마크다운 형식의 스캔 리포트를 생성합니다.

    Args:
        verdict: 최종 판정.
        violations: 위반 사항 목록.
        stats: 스캔 통계.

    Returns:
        마크다운 리포트 문자열.
    """
    verdict_emoji = {"safe": "✅", "warn": "⚠️", "block": "🚫"}.get(verdict, "❓")

    lines = [
        f"# Sentinel 스캔 리포트",
        f"",
        f"## 판정: {verdict_emoji} {verdict.upper()}",
        f"",
        f"- 스캔 파일 수: {stats.files_scanned}",
        f"- 발견된 위반: {stats.violations_found}건",
        f"- 심각(Critical): {stats.critical_count}건",
        f"- 경고(Warning): {stats.warning_count}건",
        f"- 소요 시간: {stats.scan_duration_ms:.1f}ms",
        f"- 스캔 모드: {stats.mode}",
        f"",
    ]

    if violations:
        lines.append("## 위반 사항")
        lines.append("")
        for i, v in enumerate(violations, 1):
            lines.append(f"### {i}. [{v.severity.upper()}] {v.rule}")
            lines.append(f"- 파일: `{v.file or 'N/A'}`")
            if v.line:
                lines.append(f"- 줄: {v.line}")
            lines.append(f"- 설명: {v.description}")
            if v.suggestion:
                lines.append(f"- 제안: {v.suggestion}")
            lines.append("")
    else:
        lines.append("위반 사항이 없습니다. 코드가 정책을 준수합니다. 🎉")
        lines.append("")

    return "\n".join(lines)
