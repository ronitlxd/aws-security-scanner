"""Base classes for security checks."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)


class Severity(str, Enum):
    """Finding severity levels ordered from highest to lowest."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def order(self) -> int:
        """Return numeric order for comparison (lower = more severe)."""
        return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}[self.value]

    def __lt__(self, other: "Severity") -> bool:
        return self.order < other.order

    def __le__(self, other: "Severity") -> bool:
        return self.order <= other.order


@dataclass
class Finding:
    """Represents a single security misconfiguration finding.

    Attributes:
        check_id: Unique identifier for the check that produced this finding.
        title: Short human-readable title of the issue.
        severity: Severity level (CRITICAL, HIGH, MEDIUM, LOW).
        resource: ARN or identifier of the affected resource.
        region: AWS region where the resource lives.
        cis_control: CIS AWS Foundations Benchmark v1.5 control reference.
        description: Detailed description of the issue.
        remediation: Step-by-step guidance to resolve the issue.
        detected_at: ISO-8601 timestamp when the finding was generated.
        extra: Optional additional metadata for this finding.
    """

    check_id: str
    title: str
    severity: Severity
    resource: str
    region: str
    cis_control: str
    description: str
    remediation: str
    detected_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding to a plain dictionary.

        Returns:
            A JSON-serialisable dictionary representation of this finding.
        """
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity.value,
            "resource": self.resource,
            "region": self.region,
            "cis_control": self.cis_control,
            "description": self.description,
            "remediation": self.remediation,
            "detected_at": self.detected_at,
            **({"extra": self.extra} if self.extra else {}),
        }


class BaseCheck(ABC):
    """Abstract base class for all security checks.

    Subclasses implement :meth:`run` to inspect AWS resources via a provided
    ``boto3.Session`` and return a list of :class:`Finding` objects.

    All AWS API calls must use the session passed to :meth:`run` — never
    create sessions inside check logic.  This keeps checks fully testable with
    mocked sessions.
    """

    #: Short service-scoped ID, e.g. "S3-001"
    check_id: str = ""
    #: Human-readable name
    title: str = ""
    #: Default severity when a finding is produced
    severity: Severity = Severity.MEDIUM

    @abstractmethod
    def run(self, session: Any) -> list[Finding]:
        """Execute the check against live (or mocked) AWS resources.

        Args:
            session: A ``boto3.Session`` instance used for all API calls.

        Returns:
            A (possibly empty) list of :class:`Finding` objects.
        """

    def _safe_run(self, session: Any) -> list[Finding]:
        """Wrapper that catches boto3 exceptions and logs a warning.

        Args:
            session: A ``boto3.Session`` instance.

        Returns:
            Findings from :meth:`run`, or an empty list if an error occurs.
        """
        try:
            return self.run(session)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Check %s failed — skipping. Reason: %s",
                self.check_id,
                exc,
            )
            return []
