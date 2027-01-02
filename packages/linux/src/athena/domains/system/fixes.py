"""What `athena fix` may put right on this machine: whatever the overview suggests."""

from athena import __version__
from athena.contract import Report
from athena.domains.system.overview import collect, rules


def fix_report() -> Report:
    return rules.report(collect.collect(), (), __version__)
