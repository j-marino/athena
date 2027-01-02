"""What `athena fix` may put right: whatever recon's usual sections suggest. It sends nothing."""

from athena import __version__
from athena.contract import Report
from athena.domains.recon import report


def fix_report() -> Report:
    return report.build(report.collect(), "fix", __version__)
