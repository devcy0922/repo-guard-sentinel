"""Sentinel API 엔드포인트 라우터.

코드 스캔, 정책 관리, 비동기 작업 조회 등
핵심 API 엔드포인트를 제공합니다.
"""

import logging
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse

from sentinel.agents import compile_agent_graph
from sentinel.api.models import (
    AsyncScanResponse,
    ScanRequest,
    ScanResponse,
    ViolationDetail,
)
from sentinel.api.models import (
    FixSuggestion as ApiFixSuggestion,
)
from sentinel.api.models import (
    ScanStats as ApiScanStats,
)
from sentinel.core.diff_parser import ChangeSet, get_workspace_diff, parse_diff
from sentinel.core.policy import PolicyConfig, load_policy
from sentinel.core.result import FixSuggestion as CoreFixSuggestion
from sentinel.core.result import ScanResult, Severity, Violation
from sentinel.core.workspace import resolve_workspace
from sentinel.feedback.agent_formatter import format_for_agent
from sentinel.scanners import run_static_scans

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
    policy = PolicyConfig()
    changes = ChangeSet()

    # --- 워크스페이스 모드: 로컬 경로에서 diff 및 정책 로드 ---
    if request.workspace:
        try:
            workspace_path = resolve_workspace(request.workspace)
            policy = load_policy(str(workspace_path))
            changes = await get_workspace_diff(str(workspace_path))
            diff_text = changes.raw_diff
        except (FileNotFoundError, NotADirectoryError) as exc:
            raise HTTPException(
                status_code=404,
                detail=str(exc),
            ) from exc
        except Exception as exc:
            logger.exception("워크스페이스 로드 중 오류 발생: %s", exc)
            raise HTTPException(
                status_code=500,
                detail=f"워크스페이스 로드 실패: {exc}",
            ) from exc
    else:
        # diff 텍스트 모드
        changes = parse_diff(diff_text)

    # 정책 오버라이드 지원
    if request.policy_override:
        try:
            policy_dict = policy.model_dump()
            # 간단한 딕셔너리 업데이트 병합
            for key, val in request.policy_override.items():
                if (
                    isinstance(val, dict)
                    and key in policy_dict
                    and isinstance(policy_dict[key], dict)
                ):
                    policy_dict[key].update(val)
                else:
                    policy_dict[key] = val
            policy = PolicyConfig.model_validate(policy_dict)
        except Exception as exc:
            raise HTTPException(
                status_code=422,
                detail=f"정책 오버라이드 형식이 유효하지 않습니다: {exc}",
            ) from exc

    violations: list[Violation] = []
    fixes: list[CoreFixSuggestion] = []
    verdict = "safe"
    report = ""
    files_scanned_count = len(changes.files) if changes.files else 0

    # 지능형 기능(LLM 또는 로직 분석)이 활성화되어 있고, 요청 모드가 llm 또는 full인 경우 LangGraph 사용
    use_agent_graph = request.mode in ("llm", "full") and (
        policy.llm.enabled or policy.logic_analysis.enabled
    )

    if use_agent_graph:
        logger.info("LangGraph 에이전트 검증 그래프 실행 기동")
        try:
            graph = compile_agent_graph()
            initial_state = {
                "workspace": request.workspace,
                "diff": diff_text,
                "mode": request.mode,
                "auto_fix": request.auto_fix,
                "policy_override": request.policy_override,
                "policy": policy,
                "design_docs_text": "",  # Extractor 노드가 자동으로 채움
                "static_violations": [],
                "llm_violations": [],
                "final_violations": [],
                "fixes": [],
                "verdict": "safe",
                "report": "",
                "stats": {},
            }
            # LangGraph 비동기 실행
            final_state = await graph.ainvoke(initial_state)

            violations = final_state.get("final_violations", [])
            fixes = final_state.get("fixes", [])
            verdict = final_state.get("verdict", "safe")
            report = final_state.get("report", "")
            files_scanned_count = final_state.get("stats", {}).get(
                "files_scanned", files_scanned_count
            )
        except Exception as exc:
            logger.exception(
                "LangGraph 에이전트 그래프 실행 중 오류 발생, 정적 분석으로 폴백합니다: %s",
                exc,
            )
            use_agent_graph = False

    if not use_agent_graph:
        # 기존 정적 스캔 실행 경로
        if request.mode in ("static", "full"):
            logger.info("정적 스캔 실행 (모드: %s)", request.mode)
            violations = run_static_scans(changes, policy)

        if request.auto_fix and violations:
            fixes = _generate_fixes(violations)

        result = ScanResult()
        result.add_violations(violations)
        result.attach_fixes(fixes)
        result.stats.files_scanned = files_scanned_count
        result.report = format_for_agent(result)

        verdict = result.verdict.value
        report = result.report

    # API 응답 형식으로 변환
    api_violations = [
        ViolationDetail(
            rule=v.rule_id or v.title,
            severity="critical"
            if v.severity == Severity.high
            else "warning"
            if v.severity == Severity.medium
            else "info",
            file=v.file,
            line=v.line,
            description=v.reason,
            suggestion=None,
        )
        for v in violations
    ]

    api_fixes = [
        ApiFixSuggestion(
            file=f.file,
            line=f.line,
            original=f.current_value,
            replacement=f.suggested_value,
            reason=f.instruction,
        )
        for f in fixes
    ]

    elapsed_ms = (time.monotonic() - start_time) * 1000
    api_stats = ApiScanStats(
        files_scanned=files_scanned_count,
        violations_found=len(violations),
        critical_count=sum(1 for v in violations if v.severity == Severity.high),
        warning_count=sum(1 for v in violations if v.severity == Severity.medium),
        scan_duration_ms=round(elapsed_ms, 2),
        mode=request.mode,
    )

    logger.info(
        "스캔 완료: verdict=%s, violations=%d, duration=%.1fms",
        verdict,
        len(violations),
        elapsed_ms,
    )

    return ScanResponse(
        verdict=verdict,
        violations=api_violations,
        fixes=api_fixes if api_fixes else None,
        report=report,
        stats=api_stats,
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


@router.get(
    "/skill-template",
    summary="에이전트 Skill 템플릿 다운로드",
)
async def get_skill_template() -> JSONResponse:
    """보안 감시를 위해 에이전트 환경에 연동할 Skill 템플릿 마크다운을 반환합니다."""
    skill_content = """# skills/sentinel-guard/SKILL.md
---
name: sentinel-guard
description: >
  코드 작업 완료 후 사내 기밀 유출 및 설계 원칙 위반을 자동 검증하는 보안 스킬.
  /done 또는 /review 워크플로우 실행 직전 자동으로 트리거됩니다.
---

## 트리거 조건
- `/done` 또는 `/review` 워크플로우 실행 직전
- 코드 변경사항이 존재할 때

## 실행 절차

1. **검증 실행**:
   ```bash
   sentinel scan
   ```

2. **결과 확인**:
   - exit code 0 + "✅ 판정: SAFE" -> 정상 진행
   - exit code 1 + "❌ 판정: BLOCK" -> 출력된 수정 지시에 따라 코드 수정

3. **수정 후 재검증**:
   ```bash
   sentinel scan
   ```

4. **최대 3회 반복** 후에도 violations이 남으면 사용자에게 보고

## 중요 규칙
- sentinel 검증을 통과하지 못한 코드는 절대 커밋하지 않는다
- 수정 지시의 "수정안"을 그대로 적용한다
- 수정안이 모호한 경우 사용자에게 확인을 요청한다
"""
    return JSONResponse(
        content={
            "content": skill_content,
            "format": "markdown",
        }
    )


# ──────────────────────────────────────────────
# 내부 헬퍼 함수
# ──────────────────────────────────────────────


def _generate_fixes(violations: list[Violation]) -> list[CoreFixSuggestion]:
    """위반 사항에 대한 자동 수정 제안을 생성합니다.

    Args:
        violations: 위반 사항 목록.

    Returns:
        수정 제안 목록.
    """
    fixes: list[CoreFixSuggestion] = []

    for v in violations:
        rule_name = v.rule_id or v.title
        if rule_name in ("api_key", "secret_key", "password", "private_key"):
            fixes.append(
                CoreFixSuggestion(
                    file=v.file or "unknown",
                    line=v.line or 0,
                    current_value=v.current_value,
                    suggested_value='os.environ.get("ENV_VAR_NAME")',
                    instruction=f"하드코딩된 {rule_name}를 환경변수(os.environ.get)로 대체하세요.",
                )
            )
        elif "192.168." in v.current_value or "10." in v.current_value:
            fixes.append(
                CoreFixSuggestion(
                    file=v.file or "unknown",
                    line=v.line or 0,
                    current_value=v.current_value,
                    suggested_value="<MASKED_IP>",
                    instruction="사설 IP 유출 의심. 적절한 도메인명이나 환경변수로 교체하거나, 허용된 IP라면 sentinel.yaml allowed 목록에 추가하십시오.",
                )
            )
        else:
            fixes.append(
                CoreFixSuggestion(
                    file=v.file or "unknown",
                    line=v.line or 0,
                    current_value=v.current_value,
                    suggested_value="<MASKED>",
                    instruction=v.reason,
                )
            )

    return fixes
