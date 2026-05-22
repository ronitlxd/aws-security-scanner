"""Scanner orchestration — coordinates checks and aggregates findings."""

from __future__ import annotations

import logging
from typing import Any

import boto3
import botocore.exceptions

from scanner.checks.base import BaseCheck, Finding, Severity
from scanner.checks import ebs_checks, ec2_checks, iam_checks, s3_checks

logger = logging.getLogger(__name__)

_SERVICE_CHECKS: dict[str, list[BaseCheck]] = {
    "s3": s3_checks.ALL_CHECKS,
    "iam": iam_checks.ALL_CHECKS,
    "ec2": ec2_checks.ALL_CHECKS,
    "ebs": ebs_checks.ALL_CHECKS,
}

ALL_SERVICES: list[str] = list(_SERVICE_CHECKS.keys())


class Scanner:
    """Orchestrates security checks across one or more AWS services.

    Attributes:
        profile: AWS named profile to use for authentication.
        region: AWS region override (optional).
        services: List of services to scan. Defaults to all supported services.
        min_severity: Only return findings at or above this severity.
    """

    def __init__(
        self,
        profile: str | None = None,
        region: str | None = None,
        services: list[str] | None = None,
        min_severity: Severity = Severity.LOW,
    ) -> None:
        """Initialise the scanner with connection and filter parameters.

        Args:
            profile: Named AWS profile from ``~/.aws/credentials``.
            region: AWS region to target (uses profile/env default if omitted).
            services: Services to scan; defaults to all supported services.
            min_severity: Minimum severity level to include in results.
        """
        self.profile = profile
        self.region = region
        self.services = [s.lower() for s in (services or ALL_SERVICES)]
        self.min_severity = min_severity

    def _build_session(self) -> Any:
        """Create a boto3 Session from the configured profile/region.

        Returns:
            A ``boto3.Session`` instance.

        Raises:
            botocore.exceptions.ProfileNotFound: If the named profile does not exist.
        """
        kwargs: dict[str, Any] = {}
        if self.profile:
            kwargs["profile_name"] = self.profile
        if self.region:
            kwargs["region_name"] = self.region
        return boto3.Session(**kwargs)

    def run(self) -> list[Finding]:
        """Execute all selected checks and return filtered findings.

        Returns:
            A list of :class:`Finding` objects ordered by severity (most severe first),
            filtered to ``min_severity`` and above.
        """
        try:
            session = self._build_session()
        except botocore.exceptions.ProfileNotFound as exc:
            logger.error("AWS profile not found: %s", exc)
            raise

        all_findings: list[Finding] = []

        for service in self.services:
            checks = _SERVICE_CHECKS.get(service, [])
            if not checks:
                logger.warning("Unknown service '%s' — skipping.", service)
                continue

            logger.info("Scanning service: %s (%d checks)", service.upper(), len(checks))
            for check in checks:
                logger.debug("Running check %s: %s", check.check_id, check.title)
                findings = check._safe_run(session)
                logger.info(
                    "  %s → %d finding(s)", check.check_id, len(findings)
                )
                all_findings.extend(findings)

        filtered = [f for f in all_findings if f.severity <= self.min_severity]
        filtered.sort(key=lambda f: f.severity.order)
        return filtered

    @staticmethod
    def severity_summary(findings: list[Finding]) -> dict[str, int]:
        """Count findings by severity level.

        Args:
            findings: The list of findings to summarise.

        Returns:
            A dict mapping severity name to count, e.g.
            ``{"CRITICAL": 2, "HIGH": 3, "MEDIUM": 1, "LOW": 0}``.
        """
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for finding in findings:
            counts[finding.severity.value] += 1
        return counts
