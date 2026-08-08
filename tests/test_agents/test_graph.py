"""LangGraph 에이전트 그래프 통합 테스트.
"""

from typing import Any
import pytest
from sentinel.agents import compile_agent_graph
from sentinel.core.policy import PolicyConfig
from sentinel.core.result import Severity


@pytest.mark.asyncio
async def test_agent_graph_static_mode():
    """정적 모드에서 에이전트 그래프가 위반 사항을 탐지하는지 검증"""
    graph = compile_agent_graph()

    violation_diff = (
        "diff --git a/config.py b/config.py\n"
        "index 123456..789abc 100644\n"
        "--- a/config.py\n"
        "+++ b/config.py\n"
        "@@ -1,1 +1,3 @@\n"
        " # config file\n"
        "+API_KEY = \"abcd1234efgh5678ijkl9012\"\n"
        "+SERVER_IP = \"192.0.2.1\"\n"
    )

    policy = PolicyConfig()
    # LLM 및 로직 분석 비활성화
    policy.llm.enabled = False
    policy.logic_analysis.enabled = False

    initial_state = {
        "workspace": None,
        "diff": violation_diff,
        "mode": "static",
        "auto_fix": True,
        "policy_override": None,
        "policy": policy,
        "design_docs_text": "",
        "static_violations": [],
        "llm_violations": [],
        "final_violations": [],
        "fixes": [],
        "verdict": "safe",
        "report": "",
        "stats": {},
    }

    final_state = await graph.ainvoke(initial_state)

    assert final_state["verdict"] == "block"
    violations = final_state["final_violations"]
    assert len(violations) >= 2
    assert any(v.severity == Severity.high for v in violations)
    assert len(final_state["fixes"]) >= 2
    assert "Sentinel" in final_state["report"]


@pytest.mark.asyncio
async def test_agent_graph_llm_mode_mock_false_positive():
    """LLM 모드(Mock)에서 오탐 필터링이 동작하는지 검증"""
    graph = compile_agent_graph()

    dummy_diff = (
        "diff --git a/src/utils.py b/src/utils.py\n"
        "index 123456..789abc 100644\n"
        "--- a/src/utils.py\n"
        "+++ b/src/utils.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def check():\n"
        "+    ip = '192.0.2.1'\n"
    )

    policy = PolicyConfig()
    policy.llm.enabled = True
    policy.llm.provider = "mock"

    initial_state = {
        "workspace": None,
        "diff": dummy_diff,
        "mode": "full",
        "auto_fix": True,
        "policy_override": None,
        "policy": policy,
        "design_docs_text": "",
        "static_violations": [],
        "llm_violations": [],
        "final_violations": [],
        "fixes": [],
        "verdict": "safe",
        "report": "",
        "stats": {},
    }

    final_state = await graph.ainvoke(initial_state)

    assert final_state["verdict"] == "safe"
    assert len(final_state["final_violations"]) == 0
