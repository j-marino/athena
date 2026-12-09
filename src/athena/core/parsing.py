"""Small pure parsers for system command output that more than one part reads.

The overview (Linux part) and recon both read `nmcli -t`, `ss` and `ip -j`, and domains can't
import each other, so the parsers they share live here. They're pure and standard library only,
so core still works with no parts installed. Rules that judge the results stay in each domain.
"""

import json
import re

# Addresses that only this machine can reach.
LOOPBACK = ("127.", "[::1]", "::1")
_NMCLI_SEPARATOR = re.compile(r"(?<!\\):")


def nmcli_fields(line: str) -> list[str]:
    """Split one line of `nmcli -t` output. A colon inside a value is escaped as `\\:`."""
    return _NMCLI_SEPARATOR.split(line)


def nmcli_unescape(value: str) -> str:
    """A value from `nmcli -t`, with its escaped colons put back."""
    return value.replace("\\:", ":")


def json_or(text: str, default):
    """Parsed JSON, like `ip -j` output, or `default` if it isn't JSON."""
    try:
        return json.loads(text)
    except ValueError:
        return default


def ss_listening(text: str, loopback: tuple[str, ...] = LOOPBACK) -> list[tuple[str, str, str]]:
    """Protocol, address and port of what listens beyond this machine, from `ss -H -tuln`."""
    found = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        address, _, port = fields[4].rpartition(":")
        if not address.startswith(loopback):
            found.append((fields[0], address, port))
    return sorted(set(found))
