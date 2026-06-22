# 🛡️ Repository Guard Sentinel

AI 코딩 에이전트(Claude, GPT-4o 등)의 작업 결과물에서  
사내 기밀 유출 및 설계 원칙 위반을 자동으로 검증하는 보안 감시 서비스.

## 빠른 시작

```bash
# 개발 환경 설정
make setup

# 서비스 기동
make docker-up

# CLI로 스캔
sentinel scan ~/srv/govail
```

## 주요 기능

- **정적 스캔**: 시크릿, 사설 IP, 내부 호스트명, 고엔트로피 문자열 탐지
- **LLM 문맥 분석**: 로컬 LLM(Govail Gateway 경유)으로 오탐 제거 및 문맥 판정
- **기획기반 로직 분석**: 설계 문서 대비 코드 정합성 검증 (Phase 2)
- **에이전트 자동 수정**: 위반 발견 시 수정 지시 자동 생성

## 라이선스

MIT
