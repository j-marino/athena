"""What `athena fix` may put right on this machine, from overview, storage and services."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

from athena import __version__
from athena.contract import Report
from athena.domains.system import services, storage
from athena.domains.system.overview import collect, rules


def fix_report() -> Report:
    with ThreadPoolExecutor(2) as pool:
        more = [(part, pool.submit(part.collect)) for part in (storage, services)]
        report = rules.report(collect.collect(), (), __version__)
        for part, read in more:
            report = joined(report, part.report(read.result(), __version__))
        return report


def joined(report: Report, extra: Report) -> Report:
    """Both reports as one. A change the first already suggests isn't listed twice."""
    known = {action.argv for finding in report.findings for action in finding.actions}
    added = [f for f in extra.findings if not any(a.argv in known for a in f.actions)]
    return replace(
        report, findings=(*report.findings, *added), checks=(*report.checks, *extra.checks)
    )
