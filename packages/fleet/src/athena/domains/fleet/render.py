"""A fleet report for a person: a heading per machine, in core's report layout."""

from athena.contract import Report
from athena.core import report_view as rv
from athena.core.sanitize import sanitize

REASONS = {
    "passive_only": "Athena only shows whether it's online: its checks are for Linux",
    "no_checkin": "it hasn't reported yet. On it, run: athena fleet publish",
    "bad_checkin": "its last report wasn't in the shape Athena expects, so it was ignored",
    "missing_program": "Tailscale isn't installed",
    "not_running": "Tailscale isn't connected",
    "unreadable": "the answer couldn't be read",
}


def build(snapshot: dict, report: Report) -> rv.View:
    sections = {"tailnet": "Tailnet"}
    names = {"fleet.topology": "which machines are on your tailnet"}
    for node in snapshot["nodes"]:
        marks = [node["os"], "online" if node["online"] or node["self"] else "offline"]
        marks += ["this machine"] if node["self"] else []
        marks += ["enrolled"] if node["enrolled"] and not node["self"] else []
        sections[node["id"]] = sanitize(f"{node['name']} ({', '.join(marks)}) {node['id']}")
        names[f"fleet.checkin.{node['id']}"] = "how this machine is doing"
    return rv.build(
        sections,
        (
            (finding.subject if finding.subject in sections else "tailnet", finding)
            for finding in report.ordered_findings()
        ),
        (
            (check.id.rpartition(".")[2] if "checkin" in check.id else "tailnet", check)
            for check in report.checks
        ),
        rv.Words(subject="Your machines", names=names, reasons=REASONS, shell_quote=True),
    )
