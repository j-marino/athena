"""Printing findings on the command line, shared by the tools that read challenge files."""

import json
from collections.abc import Iterable

from rich.console import Console
from rich.text import Text

from athena.core.disclaimer import DISCLAIMER
from athena.core.findings import KIND_LABELS, Finding, command_is_available
from athena.core.learning import resources_for
from athena.core.sanitize import sanitize


def print_findings(
    console: Console,
    findings: Iterable[Finding],
    nothing: str = "Nothing stood out.",
    learn: bool = True,
) -> None:
    findings = list(findings)
    if not findings:
        console.print(nothing, markup=False)
    for finding in findings:
        where = f" {finding.path}" if finding.path else ""
        label = f"[{KIND_LABELS[finding.kind]}]{where}: {sanitize(finding.title)}"
        console.print(Text(label, style="bold"))
        if finding.detail:
            console.print(Text(sanitize(finding.detail)))
        for command in finding.commands:
            missing = "" if command_is_available(command) else "  (not installed)"
            first, *rest = sanitize(command).splitlines() or [""]
            console.print(Text(f"  $ {first}{missing}", style="dim"))
            for line in rest:
                console.print(Text(f"    {line}", style="dim"))
        for path in finding.files[:10]:
            console.print(Text(f"  Saved: {path}", style="green"))
        if learn:
            for item in resources_for(finding):
                console.print(Text(f"  Learn: {item.title} ({item.site}) {item.url}", "cyan"))
    console.print(Text(DISCLAIMER, style="dim"))


def print_json(console: Console, findings: Iterable[Finding]) -> None:
    report = [
        {**finding.to_dict(), "resources": [item.url for item in resources_for(finding)]}
        for finding in findings
    ]
    console.file.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
