"""Markdown report generation."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from scanner.checks.base import Finding, Severity
from scanner.core import Scanner

_SEVERITY_EMOJI: dict[str, str] = {
    "CRITICAL": ":red_circle:",
    "HIGH": ":orange_circle:",
    "MEDIUM": ":yellow_circle:",
    "LOW": ":blue_circle:",
}


class MarkdownReporter:
    """Generates a human-readable Markdown report from scan findings.

    The report is structured for GitHub rendering and includes a summary
    table, severity-grouped findings, and per-finding remediation guidance.
    """

    def generate(
        self,
        findings: list[Finding],
        output_path: str | Path | None = None,
    ) -> str:
        """Build a Markdown report from the provided findings.

        Args:
            findings: List of :class:`Finding` objects from a scan.
            output_path: Optional file path to write the report.

        Returns:
            The Markdown-formatted report as a string.
        """
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        summary = Scanner.severity_summary(findings)

        lines: list[str] = [
            "# AWS Security Scan Report",
            "",
            f"**Generated:** {now}  ",
            f"**Total Findings:** {len(findings)}",
            "",
            "## Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
        ]

        for sev in Severity:
            count = summary[sev.value]
            emoji = _SEVERITY_EMOJI.get(sev.value, "")
            lines.append(f"| {emoji} {sev.value} | {count} |")

        lines += ["", "---", ""]

        if not findings:
            lines.append("> No findings detected. Your account appears to be clean!")
            md = "\n".join(lines)
            if output_path:
                Path(output_path).write_text(md, encoding="utf-8")
            return md

        lines.append("## Findings")
        lines.append("")

        grouped: dict[str, list[Finding]] = {}
        for f in findings:
            grouped.setdefault(f.severity.value, []).append(f)

        for sev in Severity:
            sev_findings = grouped.get(sev.value, [])
            if not sev_findings:
                continue
            emoji = _SEVERITY_EMOJI.get(sev.value, "")
            lines.append(f"### {emoji} {sev.value} ({len(sev_findings)})")
            lines.append("")

            for finding in sev_findings:
                lines += [
                    f"#### [{finding.check_id}] {finding.title}",
                    "",
                    f"| Field | Value |",
                    f"|-------|-------|",
                    f"| **Resource** | `{finding.resource}` |",
                    f"| **Region** | `{finding.region}` |",
                    f"| **CIS Control** | {finding.cis_control} |",
                    f"| **Detected At** | {finding.detected_at} |",
                    "",
                    f"**Description**",
                    "",
                    finding.description,
                    "",
                    f"**Remediation**",
                    "",
                    finding.remediation,
                    "",
                    "---",
                    "",
                ]

        md = "\n".join(lines)
        if output_path:
            Path(output_path).write_text(md, encoding="utf-8")
        return md
