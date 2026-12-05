# Repository Guard Sentinel

> AI 코딩 에이전트(Claude Code, GPT-4o, Codex…)가 만든 결과물을 **내부 기밀 유출 / 사내 IP 침해 / 정책 위반** 관점에서 자동 검증하는 보안 감시 서비스.

[![CI](https://github.com/devcy0922/repo-guard-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/devcy0922/repo-guard-sentinel/actions/workflows/ci.yml)
[![Docker image](https://github.com/devcy0922/repo-guard-sentinel/actions/workflows/docker.yml/badge.svg)](https://github.com/devcy0922/repo-guard-sentinel/actions/workflows/docker.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue.svg)](pyproject.toml)

---

## Sentinel는 무엇을 막는가

```text
   AI 에이전트가 코드 작성            Sentinel이 자동 검증             사람이 최종 확정
 ┌──────────────────────┐  PR/스캔  ┌──────────────────────────┐    ┌────────────────┐
 │ 사내 IP 하드코딩        │ ───────▶ │ 정적 스캐너 + LLM 문맥 분석 │───▶│ merge / 차단    │
 │ 테스트 픽스처 유입       │          │ verdict: safe / warn / block│    │ + 수정 가이드   │
 │ 시크릿을 코드에 직접 기술  │          │ 에이전트용 수정 지침 생성     │    └────────────────┘
 └──────────────────────┘          └──────────────────────────┘
```

| 레이어 | 스캐너 | 잡는 것 |
|---|---|---|
| 1. 정적 | **gitleaks** (기본) + `SecretScanner` (regex 백업) | 하드코딩된 API 키, 토큰, 인증서 |
| 1. 정적 | `EntropyScanner` | 패턴에 없는 고엔트로피 문자열 (Shannon entropy) |
| 1. 정적 | `NetworkScanner` | 사내/ RFC-1918 IP, 내부 호스트명 노출 |
| 1. 정적 | `AssetRegistryScanner` | 등록한 내부 자산명·토큰 블랙리스트 정확 일치 |
| 2. 문맥 | LLM (`govail` / openai / ollama / mock) | 오탐 판정, 사내 유출 여부 판단, 수정 지침 생성 |

> 상세 설계는 **[docs/architecture.md](docs/architecture.md)** 참조.

---

## 빠르게 시작하기

### 1) 개발 환경 설치

```bash
git clone https://github.com/devcy0922/repo-guard-sentinel.git
cd repo-guard-sentinel

make setup          # venv 생성 + 의존성 + 프로젝트 설치
cp .env.example .env
```

Windows PowerShell에서는 `make` 없이 동일하게:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
Copy-Item .env.example .env
```

### 2) 서비스 기동

```bash
make docker-up      # 또는: uvicorn sentinel.main:app --port 8300
# → API:  http://localhost:8300
# → Docs: http://localhost:8300/docs
# → Health: http://localhost:8300/health
```

### 3) 스캔 실행 — 경로는 항상 디렉토리 자체로 지정

> ⚠️ `~/srv/govail`처럼 **집으로 전개되는 경로 표기나 파일 하나를 넘기지 말고**,
> 스캔할 **디렉토리 절대경로**(`__dir__` 형식)를 그대로 지정하세요.
> Sentinel은 워크스페이스 루트를 기준으로 정책 파일·자산 등록부를 찾고 상대 경로를 리포트합니다.

```bash
# CLI 클라이언트 (client/sentinel) — 기본값은 현재 디렉토리 "."
sentinel scan .                  # 지금 위치한 프로젝트 루트 스캔
sentinel scan /srv/govail        # 명시적 디렉토리 절대경로
sentinel scan ./my-project       # 상대 디렉토리

# git diff 기반 (PR 게이트가 쓰는 방식)
sentinel scan-diff
```

API 직접 호출:

```bash
curl -X POST http://localhost:8300/api/v1/scan \
  -H "Authorization: Bearer $SENTINEL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"workspace": "/srv/govail", "mode": "full", "auto_fix": true}'
```

### 4) PR 게이트 붙이기 (GitHub Actions)

이 저장소에는 이미 `.github/workflows/`에 세 개 워크플로가 있습니다.

| 워크플로 | 동작 |
|---|---|
| `ci.yml` | ruff + mypy 린트, pytest(3.11/3.12), gitleaks 시크릿 스캔 |
| `pr-gate.yml` | PR diff를 Sentinel API로 보내 verdict를 PR 코멘트로 게시, `block`이면 실패 처리 |
| `docker.yml` | PR은 빌드 검증, push/tag는 GHCR 이미지 배포 |

`pr-gate.yml`을 쓰려면 리포지토리 설정에 두 개만 넣으면 됩니다:

- **Variables** → `SENTINEL_URL` (예: `https://sentinel.internal`)
- **Secrets** → `SENTINEL_API_TOKEN`

---

## 자주 쓰는 명령

```bash
make help          # 전체 목표 목록
make test          # pytest
make lint          # ruff check + mypy
make fmt           # ruff format + --fix
make docker-up     # compose 기동
make smoke         # 헬스체크 한 방
```

## 설정

| 파일 | 용도 |
|---|---|
| `.env` | 포트, LLM 프로바이더, 게이트웨이 주소, 토큰 (`.env.example` 복제) |
| `config/sentinel.default.yaml` | 스캐너/정책 기본값 |
| `config/assets/internal_assets.yaml` | 사내 자산 블랙리스트 (gitignore됨, 배포 시 볼륨 마운트) |

```bash
DEFAULT_LLM_PROVIDER=mock      # 테스트·CI 기본 (외부 호출 없음)
DEFAULT_LLM_PROVIDER=govail    # 프로덕션 권장 (Govail Gateway 경유)
```

## 문서

- **[docs/architecture.md](docs/architecture.md)** — 시스템 구조, 스캔 파이프라인, 데이터 모델
- **[docs/false-positive-controls.md](docs/false-positive-controls.md)** — 오탐 억제 설계와 회귀 케이스
- **[AGENTS.md](AGENTS.md)** — AI 에이전트 기여자용 규칙

## 라이선스

MIT
