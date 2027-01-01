"""The overview of another machine, read over a connection someone else makes.

`script()` is a fixed shell script that only reads: the overview's own commands, for the sections
below. `report()` judges what it printed, here, with the same rules. Nothing of the other machine
is saved, and Athena needn't be installed there. Who has logged in, keys, Wi-Fi and accounts are
never asked for, and the report says they weren't checked.
"""

import dataclasses
import shlex

from athena.contract import Check, Report
from athena.core import report_view as view_layout
from athena.core.sanitize import sanitize
from athena.domains.system import wording
from athena.domains.system.overview import collect, render, rules

SECTIONS = ("health", "ports", "security")
SOURCES = (
    *("df", "failed_system", "failed_user", "memory_by_program", "oom", "power"),
    *("listening", "listening_owners", "ip_addrs", "firewall_state", "firewall_services"),
    *("ufw", "nft_ruleset", "selinux", "apparmor", "secure_boot", "disks", "ntp"),
)
FILES = {
    **{name: path for name, path in collect.PROC_FILES.items() if name != "nsswitch"},
    "cpuinfo": "/proc/cpuinfo",
    "apparmor_sysfs": "/sys/module/apparmor/parameters/enabled",
    "os_release": "/etc/os-release",
}
_NOT_READ = (
    *("ssh.server", "accounts.list", "activity.logs", "network.wifi", "bluetooth.state"),
    *("updates.packages", "recovery.tools"),
)
_SETUP = """\
export LC_ALL=C TZ=UTC NO_COLOR=1 PAGER=cat SYSTEMD_PAGER= PATH="$PATH:/usr/sbin:/sbin"
c() {
  n=$1; shift
  command -v "$1" >/dev/null 2>&1 || { printf '\\n%s c %s missing\\n' "$M" "$n"; return; }
  o=$(timeout 5 "$@" 2>/dev/null </dev/null); e=$?
  printf '\\n%s c %s %s\\n%s' "$M" "$n" "$e" "$o"
}
f() {
  [ -r "$2" ] && { printf '\\n%s f %s 0\\n' "$M" "$1"; head -c "$3" "$2"; }
}
"""


def script(marker: str) -> str:
    """The script. `marker` is random each time, so nothing printed can pass for a heading."""
    commands = collect.COMMANDS | collect.OPTIONAL_COMMANDS
    lines = [f"M={shlex.quote(marker)}", _SETUP]
    lines += [f"c {name} {shlex.join(commands[name])}" for name in SOURCES]
    lines += [f"f {name} {path} {collect.CPUINFO_BYTES}" for name, path in FILES.items()]
    lines += ["printf '\\n%s c uname 0\\n' \"$M\"; uname -m", "printf '\\n%s end - 0\\n' \"$M\""]
    return "\n".join(lines) + "\n"


def snapshot(output: str, marker: str) -> dict | None:
    """What the script printed, as an overview snapshot. None if it didn't finish."""
    commands = collect.COMMANDS | collect.OPTIONAL_COMMANDS
    sources, files, machine, finished = {}, {}, "", False
    for block in output.split(f"\n{marker} ")[1:]:
        heading, _newline, text = block.partition("\n")
        kind, _space, rest = heading.partition(" ")
        name, _space, code = rest.partition(" ")
        if kind == "end":
            finished = True
        elif kind == "f" and name in FILES:
            files[name] = text
        elif name == "uname":
            machine = text.strip()
        elif kind == "c" and name in SOURCES:
            number = int(code) if code.isdigit() else None
            failure = {None: "missing_program", 0: "", 124: "timeout"}.get(number, "failed")
            sources[name] = {
                "argv": list(commands[name]),
                "exit_code": number,
                "failure": failure,
                "stdout": text,
                "truncated": False,
            }
    if not finished:
        return None
    release = (line.partition("=") for line in files.pop("os_release", "").splitlines())
    fields = {name: value.strip().strip("\"'") for name, _separator, value in release}
    return {
        "host": {
            "os_id": fields.get("ID", "unknown"),
            "os_version": fields.get("VERSION_ID", ""),
            "os_like": fields.get("ID_LIKE", ""),
            "arch": machine,
            "init": "systemd" if sources.get("failed_system", {}).get("exit_code") == 0 else "",
        },
        "user": "",
        "sources": sources,
        "files": {**dict.fromkeys(("meminfo", "pressure_cpu"), ""), **files},
        "root": None,
    }


def report(output: str, marker: str, version: str, target: str) -> Report | None:
    """The judged report. Its commands are written to run there, not here."""
    found = snapshot(output, marker)
    if found is None:
        return None
    judged = rules.report(found, SECTIONS, version)

    def there(argv: tuple[str, ...]) -> tuple[str, ...]:
        return ("ssh", "-t", target, shlex.join(argv)) if argv else ()

    findings = tuple(
        dataclasses.replace(
            finding,
            actions=tuple(
                dataclasses.replace(action, argv=there(action.argv), undo=there(action.undo))
                for action in finding.actions
            ),
        )
        for finding in judged.findings
    )
    skipped = tuple(Check(name, "skipped", "not_over_ssh") for name in _NOT_READ)
    return dataclasses.replace(
        judged,
        tool="fleet",
        command="live",
        status="partial",
        findings=findings,
        checks=(*judged.checks, *skipped),
    )


def view(judged: Report, name: str) -> view_layout.View:
    """The report laid out for a person, as the overview lays out its own.

    Hints to check something yourself are left out: they'd be about this machine, not that one.
    """
    words = dataclasses.replace(
        wording.WORDS,
        subject=sanitize(name),
        check_yourself={},
        check_commands={},
        shell_quote=True,
    )
    return view_layout.build(
        rules.SECTIONS,
        ((rules.section_of(finding.rule), finding) for finding in judged.ordered_findings()),
        ((render.section_of_check(check.id), check) for check in judged.checks),
        words,
    )
