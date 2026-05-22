"""Click-based CLI for the AWS security scanner."""

from __future__ import annotations

import logging
import sys
from typing import Optional

import click
from rich.console import Console
from rich.table import Table
from rich import box

from scanner.checks.base import Severity
from scanner.core import Scanner, ALL_SERVICES
from scanner.reporters.json_reporter import JSONReporter
from scanner.reporters.markdown_reporter import MarkdownReporter

console = Console()

_SEVERITY_STYLES: dict[str, str] = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}

_LOG_FORMAT = "%(levelname)s  %(name)s — %(message)s"


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(level=level, format=_LOG_FORMAT)


@click.group()
@click.version_option("1.0.0", prog_name="aws-scanner")
def main() -> None:
    """AWS Security Misconfiguration Scanner.

    Scans your AWS account for common security misconfigurations and maps
    findings to the CIS AWS Foundations Benchmark v1.5.

    \b
    Example usage:
      python -m scanner scan
      python -m scanner scan --services s3,iam
      python -m scanner scan --min-severity HIGH --output-json report.json
    """


@main.command()
@click.option(
    "--services",
    default=",".join(ALL_SERVICES),
    show_default=True,
    help="Comma-separated list of services to scan (s3, iam, ec2, ebs).",
)
@click.option(
    "--profile",
    default=None,
    help="AWS named profile from ~/.aws/credentials.",
)
@click.option(
    "--region",
    default=None,
    help="AWS region override (uses profile/env default if omitted).",
)
@click.option(
    "--min-severity",
    type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW"], case_sensitive=False),
    default="LOW",
    show_default=True,
    help="Only show findings at or above this severity.",
)
@click.option(
    "--output-json",
    "output_json",
    default=None,
    metavar="FILE",
    help="Write findings to a JSON file.",
)
@click.option(
    "--output-md",
    "output_md",
    default=None,
    metavar="FILE",
    help="Write findings to a Markdown file.",
)
@click.option(
    "--verbose",
    "-v",
    is_flag=True,
    default=False,
    help="Enable debug logging.",
)
def scan(
    services: str,
    profile: Optional[str],
    region: Optional[str],
    min_severity: str,
    output_json: Optional[str],
    output_md: Optional[str],
    verbose: bool,
) -> None:
    """Scan AWS resources for security misconfigurations.

    \b
    Runs all enabled checks, prints a coloured summary table, and optionally
    writes machine-readable JSON and/or human-readable Markdown reports.
    """
    _configure_logging(verbose)

    service_list = [s.strip().lower() for s in services.split(",") if s.strip()]
    severity_filter = Severity(min_severity.upper())

    console.rule("[bold blue]AWS Security Scanner[/bold blue]")
    console.print(
        f"  Services : [cyan]{', '.join(s.upper() for s in service_list)}[/cyan]"
    )
    console.print(f"  Profile  : [cyan]{profile or 'default'}[/cyan]")
    console.print(f"  Region   : [cyan]{region or 'from profile/env'}[/cyan]")
    console.print(f"  Min sev  : [cyan]{severity_filter.value}[/cyan]")
    console.print()

    scanner = Scanner(
        profile=profile,
        region=region,
        services=service_list,
        min_severity=severity_filter,
    )

    with console.status("[bold green]Scanning…[/bold green]"):
        try:
            findings = scanner.run()
        except Exception as exc:  # noqa: BLE001
            console.print(f"[bold red]Scan failed:[/bold red] {exc}")
            sys.exit(1)

    # Print individual findings
    if findings:
        console.print(f"\nFound [bold]{len(findings)}[/bold] issue(s):\n")
        for finding in findings:
            style = _SEVERITY_STYLES.get(finding.severity.value, "white")
            console.print(
                f"  [{style}][{finding.severity.value}][/{style}] "
                f"[bold]{finding.check_id}[/bold] — {finding.title}"
            )
            console.print(f"    Resource : {finding.resource}")
            console.print(f"    CIS      : {finding.cis_control}")
            console.print()
    else:
        console.print("\n[bold green]No findings above the selected severity.[/bold green]\n")

    # Summary table
    summary = Scanner.severity_summary(findings)
    table = Table(
        title="Findings Summary",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold",
    )
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")

    for sev in Severity:
        count = summary[sev.value]
        style = _SEVERITY_STYLES.get(sev.value, "white")
        table.add_row(
            f"[{style}]{sev.value}[/{style}]",
            f"[{style}]{count}[/{style}]" if count else "0",
        )

    console.print(table)

    # Write output files
    if output_json:
        JSONReporter().generate(findings, output_json)
        console.print(f"\n[green]JSON report written to:[/green] {output_json}")

    if output_md:
        MarkdownReporter().generate(findings, output_md)
        console.print(f"[green]Markdown report written to:[/green] {output_md}")

    # Exit with non-zero code if findings above threshold
    critical_high = summary.get("CRITICAL", 0) + summary.get("HIGH", 0)
    if critical_high > 0:
        sys.exit(2)
