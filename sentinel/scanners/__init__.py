"""정적 스캐너 모듈 — 모든 보안 스캐너 오케스트레이션.

``run_static_scans`` 함수를 통해 등록된 모든 스캐너를
순차 실행하고 결과를 합산하여 반환합니다.
"""

from __future__ import annotations

import logging

from sentinel.core.models import ChangeSet, PolicyConfig
from sentinel.core.result import Violation
from sentinel.scanners.asset_registry import AssetScanner
from sentinel.scanners.base import BaseScanner
from sentinel.scanners.entropy_scanner import EntropyScanner
from sentinel.scanners.gitleaks_runner import GitleaksRunner
from sentinel.scanners.network_scanner import NetworkScanner
from sentinel.scanners.secret_scanner import SecretScanner

logger = logging.getLogger(__name__)


def _get_default_scanners() -> list[BaseScanner]:
    """기본 스캐너 인스턴스 목록을 반환한다.

    Returns:
        순차 실행할 스캐너 인스턴스 리스트.
    """
    return [
        GitleaksRunner(),  # 업계 표준 엔진 (설치 시 우선)
        SecretScanner(),  # regex 백업 + 커스텀 패턴
        NetworkScanner(),
        EntropyScanner(),
        AssetScanner(),
    ]


def run_static_scans(
    changes: ChangeSet,
    config: PolicyConfig,
    *,
    scanners: list[BaseScanner] | None = None,
) -> list[Violation]:
    """모든 정적 스캐너를 순차 실행하고 결과를 합산하여 반환한다.

    각 스캐너는 독립적으로 실행되며, 한 스캐너에서 예외가 발생해도
    나머지 스캐너는 계속 실행됩니다.

    Args:
        changes: PR/커밋의 변경 집합.
        config: 정책 설정.
        scanners: 실행할 스캐너 목록. None이면 기본 스캐너 사용.

    Returns:
        모든 스캐너에서 발견된 위반 사항의 합산 리스트.
    """
    if scanners is None:
        scanners = _get_default_scanners()

    all_violations: list[Violation] = []

    for scanner in scanners:
        scanner_name = getattr(scanner, "SCANNER_NAME", scanner.__class__.__name__)
        try:
            logger.debug("스캐너 실행 시작: %s", scanner_name)
            violations = scanner.scan(changes, config)
            all_violations.extend(violations)
            logger.debug(
                "스캐너 '%s' 완료: %d건 위반 발견",
                scanner_name,
                len(violations),
            )
        except Exception:
            logger.exception(
                "스캐너 '%s' 실행 중 예외 발생 — 건너뜁니다.",
                scanner_name,
            )

    logger.info(
        "정적 스캔 완료: 총 %d건 위반 발견 (%d개 스캐너 실행)",
        len(all_violations),
        len(scanners),
    )
    return all_violations


__all__ = [
    "run_static_scans",
    "BaseScanner",
    "GitleaksRunner",
    "SecretScanner",
    "NetworkScanner",
    "EntropyScanner",
    "AssetScanner",
]
