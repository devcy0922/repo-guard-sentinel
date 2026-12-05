"""Sentinel API 엔드포인트 통합 및 단위 테스트."""

from fastapi.testclient import TestClient

from sentinel.main import app

client = TestClient(app)


def test_health_check():
    """헬스체크 엔드포인트 테스트"""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert "version" in data
    assert "llm_provider" in data


def test_get_policy_template():
    """정책 템플릿 다운로드 엔드포인트 테스트"""
    response = client.get("/api/v1/policies/default")
    assert response.status_code == 200
    data = response.json()
    assert data["policy_type"] == "default"
    assert "content" in data
    assert data["format"] == "yaml"

    # 존재하지 않는 정책
    response = client.get("/api/v1/policies/invalid-type")
    assert response.status_code == 404


def test_scan_diff_no_violations():
    """위반 사항이 없는 정상 diff 스캔 테스트"""
    normal_diff = (
        "diff --git a/src/main.py b/src/main.py\n"
        "index 123456..789abc 100644\n"
        "--- a/src/main.py\n"
        "+++ b/src/main.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def main():\n"
        "-    print('hello')\n"
        "+    print('hello world')\n"
    )

    response = client.post(
        "/api/v1/scan/diff", json={"diff": normal_diff, "mode": "static", "auto_fix": True}
    )
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "safe"
    assert len(data["violations"]) == 0
    assert data["fixes"] is None or len(data["fixes"]) == 0
    assert "report" in data
    assert "Sentinel" in data["report"]


def test_scan_diff_with_violations():
    """시크릿 및 사설 IP 위반 사항이 포함된 diff 스캔 테스트"""
    violation_diff = (
        "diff --git a/config.py b/config.py\n"
        "index 123456..789abc 100644\n"
        "--- a/config.py\n"
        "+++ b/config.py\n"
        "@@ -1,1 +1,3 @@\n"
        " # config file\n"
        '+API_KEY = "abcd1234efgh5678ijkl9012"\n'
        '+SERVER_IP = "192.168.0.100"\n'
    )

    response = client.post(
        "/api/v1/scan/diff", json={"diff": violation_diff, "mode": "static", "auto_fix": True}
    )
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "block"
    assert len(data["violations"]) >= 2

    # 위반 내용 체크
    rules = [v["rule"] for v in data["violations"]]
    assert any("SEC-" in r or "NET-" in r for r in rules)

    # 자동 수정안(fixes) 체크
    assert len(data["fixes"]) >= 2
    files = [f["file"] for f in data["fixes"]]
    assert "config.py" in files

    # 리포트 체크
    assert "report" in data
    assert (
        "위반 사항" in data["report"] or "차단됨" in data["report"] or "Sentinel" in data["report"]
    )
