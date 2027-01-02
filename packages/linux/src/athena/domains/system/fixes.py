"""What `athena fix` may put right on this machine: what the overview and storage suggest."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

from athena import __version__
from athena.contract import Report
from athena.domains.system import storage
from athena.domains.system.overview import collect, rules


def fix_report() -> Report:
    with ThreadPoolExecutor(1) as pool:
        disks = pool.submit(storage.collect)
        report = rules.report(collect.collect(), (), __version__)
        return joined(report, storage.report(disks.result(), __version__))


def joined(report: Report, extra: Report) -> Report:
    """Both reports as one. A change the first already suggests isn't listed twice."""
    known = {action.argv for finding in report.findings for action in finding.actions}
    added = [f for f in extra.findings if not any(a.argv in known for a in f.actions)]
    return replace(
        report, findings=(*report.findings, *added), checks=(*report.checks, *extra.checks)
    )
