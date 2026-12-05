"""LangGraph 기반 검증 에이전트 그래프.

에이전트 그래프 노드:
- extract_design_docs: 설계 문서 추출 (폴백: 빈 문자열)
- run_static_scans: 정적 스캔 실행
- run_logic_analysis: LLM 기반 설계/로직 분석
- combine_violations: 정적 + LLM 위반 병합
- generate_fixes: 수정 제안 생성
- generate_report: 최종 리포트 생성
"""

import logging
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from sentinel.analyzers.logic_analyzer import LogicAnalyzer
from sentinel.core.policy import PolicyConfig
from sentinel.core.result import FixSuggestion, Severity, Violation
from sentinel.feedback.agent_formatter import format_for_agent
from sentinel.scanners import run_static_scans

logger = logging.getLogger(__name__)


class AgentState(TypedDict):
    """에이전트 그래프 상태."""

    workspace: str | None
    diff: str | None
    mode: str | None
    auto_fix: bool
    policy_override: dict | None
    policy: PolicyConfig | None
    design_docs_text: str
    static_violations: list[Violation]
    llm_violations: list[Violation]
    final_violations: list[Violation]
    fixes: list[FixSuggestion]
    verdict: str
    report: str
    stats: dict


def get_update_channels(state: AgentState) -> dict[str, Any]:
    """변경된 필드만 반환 (None 또는 빈 값은 제외).

    LangGraph에서 None 값이 여러 노드에서 동시에 업데이트되면
    InvalidUpdateError가 발생합니다. 따라서 실제 변경된 필드만
    반환하여 충돌을 방지합니다.
    """
    updates = {}

    for key, value in state.items():
        if value is None:
            continue
        if isinstance(value, str) and value == "":
            continue
        if isinstance(value, list) and len(value) == 0:
            continue
        if isinstance(value, dict) and len(value) == 0:
            continue
        updates[key] = value

    return updates


def _extract_design_docs(state: AgentState) -> dict:
    """설계 문서를 추출합니다.

    현재는 빈 문자열을 반환하며, 향후 설계 문서 추출기가 구현되면
    workspace에서 design/ 폴더를 탐색하도록 확장됩니다.
    """
    return {"design_docs_text": ""}


def _run_static_scans(state: AgentState) -> dict:
    """정적 스캔을 실행합니다.

    상태의 diff와 policy를 기반으로 정적 분석을 수행하고
    static_violations에 결과를 저장합니다.
    """
    from sentinel.core.diff_parser import parse_diff

    policy = state.get("policy") or PolicyConfig()
    diff_text = state.get("diff") or ""

    parsed = parse_diff(diff_text)
    violations = run_static_scans(parsed, policy)

    return {
        "static_violations": violations,
        "stats": {
            "files_scanned": len(parsed.files),
            "static_violations_found": len(violations),
        },
    }


async def _run_logic_analysis(state: AgentState) -> dict:
    """LLM 기반 설계/로직 분석을 실행합니다.

    logic_analysis가 활성화되고 LLM 프로바이더가 사용 가능한 경우
    설계 문서와 diff를 대조하여 로직 위반을 검출합니다.
    """
    policy = state.get("policy") or PolicyConfig()

    if not policy.logic_analysis.enabled:
        return {"llm_violations": []}

    analyzer = LogicAnalyzer()
    diff_text = state.get("diff") or ""
    design_docs = state.get("design_docs_text", "")
    rules = policy.logic_analysis.rules

    if not diff_text or (not design_docs and not rules):
        return {"llm_violations": []}

    violations = await analyzer.analyze(diff_text, design_docs, rules)

    return {
        "llm_violations": violations,
        "stats": {
            "llm_violations_found": len(violations),
        },
    }


def _combine_violations(state: AgentState) -> dict:
    """정적 및 LLM 기반 위반 사항을 병합합니다.

    중복을 제거하고 severity 기준으로 정렬하여 final_violations를 생성합니다.
    """
    static_v = state.get("static_violations", [])
    llm_v = state.get("llm_violations", [])

    all_violations = static_v + llm_v

    seen = set()
    unique_violations = []
    for v in all_violations:
        key = (v.rule_id, v.file, v.line or 0)
        if key not in seen:
            seen.add(key)
            unique_violations.append(v)

    severity_order = {Severity.high: 0, Severity.medium: 1, Severity.low: 2}
    unique_violations.sort(key=lambda v: severity_order.get(v.severity, 3))

    verdict = (
        "block"
        if any(v.severity in (Severity.high, Severity.medium) for v in unique_violations)
        else "safe"
    )

    return {
        "final_violations": unique_violations,
        "verdict": verdict,
    }


def _generate_fixes(state: AgentState) -> dict:
    """위반 사항에 대한 자동 수정 제안을 생성합니다.

    auto_fix가 활성화되어 있고 위반 사항이 있는 경우
    각 위반에 대한 FixSuggestion를 생성합니다.
    """
    if not state.get("auto_fix", False):
        return {}

    violations = state.get("final_violations", [])
    fixes: list[FixSuggestion] = []

    for v in violations:
        rule_name = v.rule_id or v.title
        if rule_name in ("api_key", "secret_key", "password", "private_key"):
            fixes.append(
                FixSuggestion(
                    file=v.file or "unknown",
                    line=v.line or 0,
                    current_value=v.current_value,
                    suggested_value='os.environ.get("ENV_VAR_NAME")',
                    instruction=f"하드코딩된 {rule_name}를 환경변수(os.environ.get)로 대체하세요.",
                )
            )
        elif "192.168." in str(v.current_value) or "10." in str(v.current_value):
            fixes.append(
                FixSuggestion(
                    file=v.file or "unknown",
                    line=v.line or 0,
                    current_value=v.current_value,
                    suggested_value="<MASKED_IP>",
                    instruction="사설 IP 유출 의심. 적절한 도메인명이나 환경변수로 교체하거나, 허용된 IP라면 sentinel.yaml allowed 목록에 추가하십시오.",
                )
            )
        else:
            fixes.append(
                FixSuggestion(
                    file=v.file or "unknown",
                    line=v.line or 0,
                    current_value=v.current_value,
                    suggested_value="<MASKED>",
                    instruction=v.reason,
                )
            )

    return {"fixes": fixes}


def _generate_report(state: AgentState) -> dict:
    """최종 리포트를 생성합니다.

    위반 사항, 수정 제안, 판정 결과를 포함한
    포맷팅된 리포트를 생성합니다.
    """
    from sentinel.core.result import ScanResult

    result = ScanResult()
    result.add_violations(state.get("final_violations", []))
    result.attach_fixes(state.get("fixes", []))
    result.stats.files_scanned = state.get("stats", {}).get("files_scanned", 0)
    result.report = format_for_agent(result)

    return {"report": result.report}


def _should_run_llm(state: AgentState) -> str:
    """LLM 분석 노드를 실행할지 라우팅합니다."""
    policy = state.get("policy") or PolicyConfig()
    mode = state.get("mode", "static")

    if mode in ("llm", "full") and (policy.llm.enabled or policy.logic_analysis.enabled):
        return "run_logic_analysis"
    return "combine_violations"


def _should_run_fixes(state: AgentState) -> str:
    """수정 제안 생성 노드를 실행할지 라우팅합니다."""
    if state.get("auto_fix", False):
        return "generate_fixes"
    return "generate_report"


def compile_agent_graph() -> StateGraph:
    """에이전트 검증 그래프를 컴파일합니다.

    그래프 구조:
        extract_design_docs -> run_static_scans -> (llm?) -> combine_violations -> (fixes?) -> generate_report -> END

    Returns:
        컴파일된 LangGraph StateGraph 인스턴스.
    """
    workflow = StateGraph(AgentState)

    # 노드 추가
    workflow.add_node("extract_design_docs", _extract_design_docs)
    workflow.add_node("run_static_scans", _run_static_scans)
    workflow.add_node("run_logic_analysis", _run_logic_analysis)
    workflow.add_node("combine_violations", _combine_violations)
    workflow.add_node("generate_fixes", _generate_fixes)
    workflow.add_node("generate_report", _generate_report)

    # 엣지 연결
    workflow.set_entry_point("extract_design_docs")
    workflow.add_edge("extract_design_docs", "run_static_scans")
    workflow.add_conditional_edges(
        "run_static_scans",
        _should_run_llm,
        {
            "run_logic_analysis": "run_logic_analysis",
            "combine_violations": "combine_violations",
        },
    )
    workflow.add_edge("run_logic_analysis", "combine_violations")
    workflow.add_conditional_edges(
        "combine_violations",
        _should_run_fixes,
        {
            "generate_fixes": "generate_fixes",
            "generate_report": "generate_report",
        },
    )
    workflow.add_edge("generate_fixes", "generate_report")
    workflow.add_edge("generate_report", END)

    return workflow.compile()
