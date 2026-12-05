# Repository Guard Sentinel — 아키텍처

AI 에이전트 산출물을 검증하는 파이프라인의 구조와 데이터 흐름.
사용법·설치는 [README.md](../README.md), 오탐 억제 상세는
[false-positive-controls.md](false-positive-controls.md) 참조.

## 1. 전체 구조

```text
                         ┌───────────────────────────────────────────────┐
  GitHub PR ──diff──▶    │                 Sentinel API                  │
  CLI(sentinel scan) ──▶ │   FastAPI :8300  /api/v1/scan[,/scan/diff]    │
  CI(pr-gate.yml) ──▶    │   Bearer 토큰 인증 · Prometheus /metrics       │
                         └──────────────────┬────────────────────────────┘
                                            │
                          ┌─────────────────▼──────────────────┐
                          │      Layer 1 — 정적 스캐너 (동기)     │
                          │  GitleaksRunner   SecretScanner(백업)│
                          │  EntropyScanner   NetworkScanner     │
                          │  AssetRegistryScanner                │
                          └─────────────────┬──────────────────┘
                                            │ Violation 목록
                          ┌─────────────────▼──────────────────┐
                          │      Layer 2 — LLM 문맥 분석         │
                          │  ContextAnalyzer: FP/TN 판정, 심각도   │
                          │  LogicAnalyzer: 설계문서 대조 (Phase 2)│
                          └─────────────────┬──────────────────┘
                                            │ verdict: safe / warn / block
                          ┌─────────────────▼──────────────────┐
                          │      에이전트 피드백 생성             │
                          │  AgentFormatter: 수정 지침 Markdown   │
                          │  PR 코멘트 · CLI 출력                │
                          └────────────────────────────────────┘
```

## 2. 패키지 맵

| 경로 | 역할 |
|---|---|
| `sentinel/main.py` | FastAPI 앱, lifespan, Bearer 인증 미들웨어, `/health`, `/metrics` |
| `sentinel/api/` | 엔드포인트(`endpoints.py`)·요청/응답 스키마(`models.py`), prefix `/api/v1` |
| `sentinel/core/` | `config.py`(env 설정), `models.py`(정책 YAML 스키마), `policy.py`, `diff_parser.py`, `workspace.py`, `result.py`(Severity/Verdict) |
| `sentinel/scanners/` | Layer 1 스캐너들. `base.py`의 `BaseScanner` 공통 인터페이스, `__init__.py`가 기본 등록·`run_static_scans()` |
| `sentinel/analyzers/` | Layer 2 LLM 분석 프롬프트·판정 로직 |
| `sentinel/providers/` | LLM 어댑터: `mock`(기본) / `govail`(게이트웨이) / `openai` — `base.py` 공통 |
| `sentinel/agents/` | LangGraph 검증 그래프 (`compile_agent_graph`) |
| `sentinel/feedback/` | `AgentFormatter` — 위반 목록 → 에이전트 실행 가능 수정 지침 |
| `client/` | bash CLI 래퍼(`sentinel`) + 설치 스크립트. 서버와 무관하게 curl로 API 호출 |
| `config/` | `sentinel.default.yaml`(기본 정책), `sentinel.public.yaml`(외부 공개형), `assets/internal_assets.yaml`(gitignore) |

## 3. 스캔 파이프라인

1. **입력 해석** — `workspace` 경로(디렉토리 절대경로) 또는 raw unified diff.
   `core/workspace.py`가 루트 유효성·정책 파일 탐색(`POLICY.md` 등)·스캔 대상 파일 목록을 만든다.
2. **Layer 1 정적 스캔** — `run_static_scans()`가 등록 순서대로 실행:
   - `GitleaksRunner`: ChangeSet에서 diff를 재구성해 `gitleaks git --no-git --redact` 실행,
     JSON 리포트를 Violation으로 변환. 바이너리 없으면 로그 후 스킵(백업이 커버).
   - `SecretScanner`: regex 패턴(api_key, ghp_, glpat-, AWS 등) — gitleaks 백업 + 커스텀 패턴.
   - `EntropyScanner`: Shannon entropy 임계값. URL/UUID/gitlink/색상값 제외.
   - `NetworkScanner`: blocked_ranges(RFC-1918) 사내 IP, 내부 호스트명.
   - `AssetRegistryScanner`: `internal_assets.yaml` 블랙리스트 토큰 정확 일치 → 기밀 유출 취급.
3. **Layer 2 LLM 분석** — high 심각도 위반만 컨텍스트를 첨부해 프로바이더로 보낸다.
   응답 키워드(violation/secret/leak/block)로 FP/TN을 판정하고 심각도를 조정한다.
   mock 프로바이더는 결정론적 응답으로 CI에서 외부 호출 없이 이 경로를 테스트한다.
4. **Verdict 집계** — `policy.py`의 규칙(예: high ≥ 1 → block, warn 수준 ≥ 1 → warn)으로
   `safe / warn / block` 결정. PR 게이트는 `block`에서 워크플로를 실패시킨다.
5. **피드백** — `AgentFormatter`가 파일·라인·수정 지침을 Markdown으로 생성해
   API 응답과 PR 코멘트에 그대로 들어간다.

## 4. 데이터 모델 (요약)

```text
ScanRequest { workspace | diff, mode: full|static, auto_fix }
   └─▶ ScanResponse { verdict, violations[], report(markdown), task_id? }
Violation { scanner, rule, severity(critical|high|medium|low), file, line,
            current_value(마스킹됨), suggestion }
```

- 심각도는 `core/result.py`의 `Severity`, 판정은 `Verdict`.
- 시크릿 값은 리포트에 항상 마스킹(`abc123***`)되어 기록된다.

## 5. 배포 토폴로지

```text
GHCR 이미지 ──▶ docker compose: sentinel-api(:8300, healthcheck)
                          └──(profile: temporal)── sentinel-worker (Phase 2)
볼륨: /srv:ro(스캔 대상), config/assets:ro(블랙리스트)
GitHub Actions: ci.yml(린트/테스트/gitleaks) · pr-gate.yml(verdict 게이트) · docker.yml(빌드/배포)
```

## 6. 확장 지점

- **새 스캐너**: `BaseScanner` 상속 → `scanners/__init__.py::_get_default_scanners()` 등록 → 정책 YAML에 설정 섹션.
- **새 LLM 프로바이더**: `providers/base.py` 인터페이스 구현 → `providers/__init__.py` 팩토리 등록.
- **비동기/배치**: `/scan/diff`는 이미 `task_id`를 반환; Temporal 워커(Phase 2)가 같은 파이프라인을 재사용한다.
