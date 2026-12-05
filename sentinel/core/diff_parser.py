"""
Git diff 텍스트 파싱 유틸리티.

unidiff 라이브러리를 사용하여 unified diff 형식의 텍스트를 파싱하고,
변경된 파일 및 라인 정보를 구조화된 데이터로 변환합니다.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from pathlib import Path

from unidiff import PatchSet

logger = logging.getLogger(__name__)


@dataclass
class AddedLine:
    """추가된 라인 정보.

    Attributes:
        line_number: 파일 내 라인 번호.
        content: 라인 텍스트 내용.
    """

    line_number: int
    content: str


@dataclass
class DeletedLine:
    """삭제된 라인 정보.

    Attributes:
        line_number: 원본 파일 내 라인 번호.
        content: 라인 텍스트 내용.
    """

    line_number: int
    content: str


@dataclass
class ChangedFile:
    """변경된 파일 정보.

    단일 파일의 추가/삭제 라인 정보를 담고 있습니다.

    Attributes:
        path: 변경된 파일의 상대 경로.
        additions: 추가된 라인 목록.
        deletions: 삭제된 라인 목록.
    """

    path: str
    additions: list[AddedLine] = field(default_factory=list)
    deletions: list[DeletedLine] = field(default_factory=list)

    @property
    def added_lines(self) -> list[AddedLine]:
        """스캐너 호환용 added_lines 프로퍼티."""
        return self.additions

    @property
    def deleted_lines(self) -> list[DeletedLine]:
        """스캐너 호환용 deleted_lines 프로퍼티."""
        return self.deletions


@dataclass
class ChangeSet:
    """전체 변경 세트.

    하나의 diff에 포함된 모든 파일 변경 사항을 포함합니다.

    Attributes:
        files: 변경된 파일 목록.
        raw_diff: 원본 diff 텍스트.
    """

    files: list[ChangedFile] = field(default_factory=list)
    raw_diff: str = ""


def parse_diff(diff_text: str) -> ChangeSet:
    """unified diff 텍스트를 파싱하여 구조화된 ChangeSet을 반환합니다.

    unidiff 라이브러리를 사용하여 diff 텍스트를 파싱하고,
    각 파일의 추가/삭제 라인을 추출합니다.

    Args:
        diff_text: unified diff 형식의 텍스트.

    Returns:
        ChangeSet: 파싱된 변경 세트.
    """
    if not diff_text.strip():
        return ChangeSet(raw_diff=diff_text)

    try:
        patch = PatchSet(diff_text)
    except Exception as exc:
        logger.error("diff 파싱 실패: %s", exc)
        return ChangeSet(raw_diff=diff_text)

    changed_files: list[ChangedFile] = []

    for patched_file in patch:
        file_path = patched_file.path
        additions: list[AddedLine] = []
        deletions: list[DeletedLine] = []

        for hunk in patched_file:
            for line in hunk:
                if line.is_added:
                    additions.append(
                        AddedLine(
                            line_number=line.target_line_no or 0,
                            content=line.value.rstrip("\n"),
                        )
                    )
                elif line.is_removed:
                    deletions.append(
                        DeletedLine(
                            line_number=line.source_line_no or 0,
                            content=line.value.rstrip("\n"),
                        )
                    )

        changed_files.append(
            ChangedFile(
                path=file_path,
                additions=additions,
                deletions=deletions,
            )
        )

    return ChangeSet(files=changed_files, raw_diff=diff_text)


async def get_workspace_diff(workspace: str) -> ChangeSet:
    """워크스페이스의 git diff HEAD 결과를 파싱합니다.

    지정된 워크스페이스 디렉토리에서 git diff HEAD 명령을 실행하고,
    그 결과를 ChangeSet으로 변환합니다.

    Args:
        workspace: git 저장소 루트 경로.

    Returns:
        ChangeSet: 현재 워킹 디렉토리와 HEAD 간의 차이.

    Raises:
        RuntimeError: git diff 실행 실패 시 발생.
    """
    workspace_path = Path(workspace).resolve()

    if not (workspace_path / ".git").exists():
        logger.warning("git 저장소가 아닙니다: %s", workspace_path)
        return ChangeSet()

    try:
        proc = await asyncio.create_subprocess_exec(
            "git",
            "diff",
            "HEAD",
            cwd=str(workspace_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()

        if proc.returncode != 0:
            error_msg = stderr.decode("utf-8", errors="replace").strip()
            logger.error("git diff 실행 실패 (코드 %d): %s", proc.returncode, error_msg)
            raise RuntimeError(f"git diff 실행 실패: {error_msg}")

        diff_text = stdout.decode("utf-8", errors="replace")
        return parse_diff(diff_text)

    except FileNotFoundError:
        logger.error("git 실행 파일을 찾을 수 없습니다.")
        raise RuntimeError("git 실행 파일을 찾을 수 없습니다.") from None
