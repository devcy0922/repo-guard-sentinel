# Repository Guard Sentinel — AI 에이전트 기여자 규칙

이 저장소에서 작업하는 모든 AI 코딩 에이전트(Claude Code, Codex, GPT-4o, 로컬 에이전트…)가
따라야 할 **단일 규칙 파일**입니다. 다른 규칙 파일(`.ai/`, `.cursor/` 등)은 사용하지 않습니다.

## 1. 코드 & 테스트 규칙

- **테스트 필수**: 스키마 변경·신기능 추가 시 `tests/`에 단위 테스트를 함께 커밋합니다.
  스캐너 동작을 바꾸면 탐지 케이스와 **오탐 회귀 케이스**를 둘 다 넣습니다.
- **린트 게이트**: 커밋 전 `make lint`(ruff check + mypy)가 통과해야 합니다.
  포맷은 `make fmt`(ruff format + --fix)로 통일합니다. ruff 버전이 CI와 다를 수 있으니
  CI와 같은 버전에서 한 번 확인하세요.
- **오탐 억제 우선**: 시크릿/엔트로피 스캐너에 예외를 추가할 때는
  [docs/false-positive-controls.md](docs/false-positive-controls.md)의 회귀 케이스 표를 갱신합니다.
  Git object ID, 빈 환경변수 참조(`${VAR:-}`), 테스트 픽스처는 오탐으로 처리하면 안 됩니다.

## 2. 실행 환경

- 개발은 프로젝트 루트 기준 **절대경로**로 실행하세요. 홈 전개(`~`)나 파일 단위 인자가 아니라
  스캔 대상은 항상 **디렉토리 경로**입니다 (`sentinel scan /srv/govail`, `sentinel scan .`).
- 의존성 설치: `make setup` (venv) 또는 `pip install -e ".[dev]"`.
  CI는 `setuptools>=69` + `--no-build-isolation`을 사용하므로 서브패키지 누락이 나면
  빌드 격리 여부를 먼저 확인하세요.
- 테스트·CI에서는 항상 `DEFAULT_LLM_PROVIDER=mock`로 외부 LLM 호출 없이 실행합니다.
  프로덕션 기본값은 `govail`(Govail Gateway 경유)입니다.

## 3. 보안 & 기밀

- `.env`, `config/assets/internal_assets.yaml`, `docs/internal/`는 **커밋하지 않습니다** (gitignore).
- 실제 토큰·시크릿을 테스트 픽스처로 넣지 마세요. 가짜 값(`ghp_` + 더미, TEST-NET IP `192.0.2.x`)만 사용합니다.
  단, 탐지 로직 자체를 검증하는 테스트는 RFC-1918(`192.168.x`)처럼 실제로 매칭되는 값을 써야 합니다.
- 새 스캐너는 `sentinel/scanners/base.py`의 `BaseScanner`를 상속하고 `__init__.py`에 등록합니다.

## 4. PR & CI

- main 직접 push는 허용되지만, PR 게이트(`pr-gate.yml`)가 `block` verdict를 내리면 머지하지 않습니다.
- 새 GitHub Actions 워크플로를 추가할 때 토큰은 반드시 `secrets.` / `vars.`로만 참조합니다.
