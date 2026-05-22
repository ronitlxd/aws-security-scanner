"""JSON report generation."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanner.checks.base import Finding
from scanner.core import Scanner


class JSONReporter:
    """Serialises scan findings to a structured JSON report.

    The output schema is designed for machine consumption and includes a
    summary block alongside the raw findings array.
    """

    def generate(
        self,
        findings: list[Finding],
        output_path: str | Path | None = None,
    ) -> str:
        """Build a JSON report from the provided findings.

        Args:
            findings: List of :class:`Finding` objects from a scan.
            output_path: Optional file path to write the report. If omitted,
                         the JSON string is returned but not written to disk.

        Returns:
            The JSON-formatted report as a string.
        """
        summary = Scanner.severity_summary(findings)
        report: dict[str, Any] = {
            "scan_metadata": {
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "total_findings": len(findings),
                "severity_summary": summary,
                "scanner_version": "1.0.0",
            },
            "findings": [f.to_dict() for f in findings],
        }

        json_str = json.dumps(report, indent=2)

        if output_path:
            Path(output_path).write_text(json_str, encoding="utf-8")

        return json_str
