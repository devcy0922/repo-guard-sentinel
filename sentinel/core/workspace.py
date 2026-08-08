"""
워크스페이스 경로 해석 및 파일 유틸리티.

워크스페이스 경로 검증, 파일 안전 읽기, 정책 파일 탐색,
설계 문서 로드, 스캔 대상 파일 목록화 등의 기능을 제공합니다.
"""

from __future__ import annotations

import fnmatch
import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

# ── 기본 제외 패턴 (항상 적용) ────────────────────────────────
_ALWAYS_EXCLUDE = {
    ".git",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "node_modules",
    ".venv",
    "venv",
    "target",
}


def resolve_workspace(path: str) -> Path:
    """워크스페이스 경로를 절대 경로로 변환하고 존재 여부를 확인합니다.

    상대 경로를 절대 경로로 변환하며, 경로가 존재하지 않거나
    디렉토리가 아닌 경우 예외를 발생시킵니다.
    """
    # M1 Max 로컬 에디터 절대경로 -> 컨테이너 마운트 경로(/srv) 보정 매핑
    for prefix in ["/path/to/project/srv", "/Users/yooncy/srv"]:
        if path.startswith(prefix):
            path = "/srv" + path[len(prefix):]
            break

    resolved = Path(path).resolve()

    if not resolved.exists():
        raise FileNotFoundError(f"워크스페이스 경로가 존재하지 않습니다: {resolved}")

    if not resolved.is_dir():
        raise NotADirectoryError(f"워크스페이스 경로가 디렉토리가 아닙니다: {resolved}")

    return resolved


def read_file_safe(path: Path, max_size: int = 1_000_000) -> Optional[str]:
    """파일을 안전하게 읽어 문자열로 반환합니다.

    파일 크기 제한을 적용하여 메모리 과다 사용을 방지합니다.
    바이너리 파일이나 읽기 실패 시 None을 반환합니다.

    Args:
        path: 읽을 파일의 경로.
        max_size: 최대 허용 파일 크기 (바이트, 기본 1MB).

    Returns:
        Optional[str]: 파일 텍스트 내용 또는 None (실패 시).
    """
    try:
        if not path.is_file():
            logger.debug("파일이 아니거나 존재하지 않습니다: %s", path)
            return None

        file_size = path.stat().st_size
        if file_size > max_size:
            logger.warning(
                "파일 크기(%d 바이트)가 최대 허용 크기(%d 바이트)를 초과합니다: %s",
                file_size,
                max_size,
                path,
            )
            return None

        return path.read_text(encoding="utf-8", errors="replace")

    except PermissionError:
        logger.warning("파일 읽기 권한이 없습니다: %s", path)
        return None
    except OSError as exc:
        logger.error("파일 읽기 오류: %s — %s", path, exc)
        return None


def find_policy_file(workspace: Path) -> Optional[Path]:
    """워크스페이스에서 sentinel.yaml 정책 파일을 탐색합니다.

    워크스페이스 루트에서 sentinel.yaml 또는 sentinel.yml 파일을
    순서대로 탐색하여 첫 번째로 발견된 파일의 경로를 반환합니다.

    Args:
        workspace: 워크스페이스 절대 경로.

    Returns:
        Optional[Path]: 발견된 정책 파일 경로 또는 None.
    """
    candidates = ["sentinel.yaml", "sentinel.yml"]

    for filename in candidates:
        policy_path = workspace / filename
        if policy_path.is_file():
            logger.info("정책 파일을 발견했습니다: %s", policy_path)
            return policy_path

    logger.debug("정책 파일을 찾을 수 없습니다: %s", workspace)
    return None


def read_design_docs(workspace: Path, doc_paths: list[str]) -> str:
    """설계 문서를 읽어 하나의 문자열로 합칩니다.

    지정된 설계 문서 파일들을 순서대로 읽고, 구분자를 포함하여
    하나의 텍스트로 병합합니다. 읽기 실패한 파일은 건너뜁니다.

    Args:
        workspace: 워크스페이스 절대 경로.
        doc_paths: 워크스페이스 기준 상대 경로 목록.

    Returns:
        str: 합쳐진 설계 문서 텍스트 (파일이 없으면 빈 문자열).
    """
    sections: list[str] = []

    for doc_rel_path in doc_paths:
        doc_path = workspace / doc_rel_path

        content = read_file_safe(doc_path)
        if content is None:
            logger.warning("설계 문서를 읽을 수 없습니다: %s", doc_path)
            continue

        header = f"--- {doc_rel_path} ---"
        sections.append(f"{header}\n{content}")

    return "\n\n".join(sections)


def list_scannable_files(
    workspace: Path,
    include: list[str],
    exclude: list[str],
) -> list[Path]:
    """glob 패턴으로 스캔 대상 파일 목록을 생성합니다.

    include 패턴에 매칭되고 exclude 패턴에 매칭되지 않는
    파일들의 절대 경로 목록을 반환합니다.
    .git, __pycache__ 등 기본 제외 디렉토리는 항상 무시됩니다.

    Args:
        workspace: 워크스페이스 절대 경로.
        include: 포함할 glob 패턴 목록.
        exclude: 제외할 glob 패턴 목록.

    Returns:
        list[Path]: 스캔 대상 파일의 절대 경로 목록 (정렬됨).
    """
    included_files: set[Path] = set()

    # include 패턴 적용
    for pattern in include:
        for matched in workspace.glob(pattern):
            if matched.is_file():
                included_files.add(matched)

    # exclude 패턴 적용
    result: list[Path] = []
    for file_path in included_files:
        rel_path = file_path.relative_to(workspace)
        rel_str = str(rel_path)

        # 기본 제외 디렉토리 검사
        if any(part in _ALWAYS_EXCLUDE for part in rel_path.parts):
            continue

        # exclude 패턴 매칭 검사
        excluded = False
        for pattern in exclude:
            if fnmatch.fnmatch(rel_str, pattern):
                excluded = True
                break

        if not excluded:
            result.append(file_path)

    result.sort()
    return result
