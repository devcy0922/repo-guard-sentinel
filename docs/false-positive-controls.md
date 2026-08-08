# Sentinel False-positive Controls

## Goal

환경변수 참조와 Git object ID처럼 값의 안전성이 구조로 증명되는 문자열만 정적 탐지에서 제외한다. 파일 전체나 `TOKEN`, 40-character hex 전체를 허용하지 않는다.

```mermaid
flowchart TD
    A["Added diff line"] --> B{"Exact empty environment reference assignment?"}
    B -->|yes| C["Skip secret value patterns"]
    B -->|no| D["Run secret patterns"]
    A --> E{"Exact Git submodule commit metadata?"}
    E -->|yes| F["Skip entropy check for Git object ID"]
    E -->|no| G["Run entropy thresholds"]
```

## Why safe

- `${GITHUB_TOKEN:-}` contains no credential value. The exception requires the entire assignment value to be one environment interpolation with an empty default. A literal default such as `${GITHUB_TOKEN:-ghp_...}` does not match the exception and remains scannable.
- `Subproject commit <40-hex>` is Git-generated gitlink metadata. The exception requires the complete added line to match that grammar, with only the optional `-dirty` suffix.
- Arbitrary 40-character hex strings, assignments, and provider-specific credentials retain the existing scanners and thresholds.

## Required regression cases

| Case | Expected |
|---|---|
| `GITHUB_TOKEN: "${GITHUB_TOKEN:-}"` | SAFE |
| literal `ghp_...` credential | BLOCK |
| `Subproject commit <40-hex>-dirty` | SAFE |
| unrelated high-entropy 40-character hex | WARN/BLOCK according to policy |
