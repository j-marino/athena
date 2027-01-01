"""What this machine's processor can run."""

import re

_ISA_LEVELS = (
    (2, ("cx16", "lahf_lm", "popcnt", "sse4_1", "sse4_2", "ssse3")),
    (3, ("avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "lzcnt", "movbe", "xsave")),
    (4, ("avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl")),
)


def isa_level(cpuinfo: str) -> int | None:
    """Which x86-64 level this processor has, 1 to 4, from /proc/cpuinfo's flags."""
    match = re.search(r"^flags\s*:(.*)$", cpuinfo, re.M)
    if not match:
        return None
    flags = set(match[1].split())
    if "abm" in flags:  # How Linux lists lzcnt.
        flags.add("lzcnt")
    level = 1
    for number, needed in _ISA_LEVELS:
        if not flags.issuperset(needed):
            break
        level = number
    return level
