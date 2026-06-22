"""BaseScanner — 모든 정적 스캐너의 추상 기본 클래스.

각 스캐너는 이 클래스를 상속하고 ``scan`` 메서드를 구현하여
ChangeSet의 변경 내용을 검사합니다.
"""

from __future__ import annotations

import fnmatch
from abc import ABC, abstractmethod

from sentinel.core.models import ChangeSet, PolicyConfig
from sentinel.core.result import Violation


class BaseScanner(ABC):
    """정적 스캐너 추상 기본 클래스.

    모든 스캐너는 이 클래스를 상속하여 ``scan`` 메서드를 구현해야 합니다.
    공통 유틸리티 메서드(화이트리스트 확인 등)를 제공합니다.
    """

    @abstractmethod
    def scan(
        self, changes: ChangeSet, config: PolicyConfig
    ) -> list[Violation]:
        """변경 집합을 스캔하여 위반 사항 목록을 반환한다.

        Args:
            changes: PR/커밋의 변경 집합.
            config: 정책 설정.

        Returns:
            발견된 위반 사항 리스트.
        """
        ...

    def _is_in_allow_list(
        self, value: str, allow_patterns: list[str]
    ) -> bool:
        """값이 허용 목록(화이트리스트) 패턴에 매칭되는지 확인한다.

        glob 스타일 패턴 매칭(``fnmatch``)을 사용합니다.

        Args:
            value: 검사할 문자열.
            allow_patterns: glob 패턴 목록.

        Returns:
            매칭되는 패턴이 하나라도 있으면 True.
        """
        for pattern in allow_patterns:
            if fnmatch.fnmatch(value, pattern):
                return True
        return False
