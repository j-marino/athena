"""Runs the few commands that fix something, and nothing else. Every one is on a reviewed list.

A fix never comes from an agent, a file or the command line: it's an `Action` that Athena's own
rules made a moment ago, and it's checked against `RULES` again here. No shell. Names, like a
service's, must match a strict pattern. What isn't on the list stays something to copy.

- `small`: needs no root and can be undone. An agent may apply these while a person allows it.
- Everything else needs a person at a terminal. With sudo, it asks for the password every time.
"""

import os
import re
import subprocess
from dataclasses import dataclass

from athena.contract import argv
from athena.contract.agent import agent_clean
from athena.safety import probe

TIMEOUT = 60  # For small fixes. A person can stop any other with Ctrl+C.
SHOWN = 2000
UNIT = re.compile(
    r"(?!-)[A-Za-z0-9:_.@\\-]{1,200}\.(?:service|socket|timer|mount|path|target)|"
    r"(?!-)[A-Za-z0-9_][A-Za-z0-9_@-]{0,80}"
)
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+._-]{0,80}")
SIZE = re.compile(r"--vacuum-(?:size|time)=[1-9][0-9]{0,5}(?:[KMGT]|d|weeks|months)?")
ON_OFF = re.compile(r"true|false")
_MEDIA = "org.gnome.desktop.media-handling"


@dataclass(frozen=True)
class Rule:
    words: tuple[str | re.Pattern, ...]
    small: bool = False
    many: bool = False  # The last word may be given more than once, like several units.


def _rule(text: str, *names: re.Pattern, small: bool = False, many: bool = False) -> Rule:
    return Rule((*argv(text), *names), small, many)


RULES: tuple[Rule, ...] = (
    _rule("bluetoothctl discoverable off", small=True),
    _rule("bluetoothctl discoverable on", small=True),
    _rule("powerprofilesctl set balanced", small=True),
    _rule("powerprofilesctl set power-saver", small=True),
    _rule("rfkill block bluetooth", small=True),
    _rule("rfkill unblock bluetooth", small=True),
    _rule(f"gsettings set {_MEDIA} automount", ON_OFF, small=True),
    _rule(f"gsettings set {_MEDIA} autorun-never", ON_OFF, small=True),
    _rule("systemctl --user enable --now", UNIT, small=True, many=True),
    _rule("systemctl --user disable --now", UNIT, small=True, many=True),
    _rule("systemctl --user restart", UNIT, many=True),
    _rule("systemctl --user reset-failed", UNIT, many=True),
    _rule("systemctl --user daemon-reload"),
    _rule("sudo systemctl enable --now", UNIT, many=True),
    _rule("sudo systemctl disable --now", UNIT, many=True),
    _rule("sudo systemctl start", UNIT, many=True),
    _rule("sudo systemctl stop", UNIT, many=True),
    _rule("sudo systemctl restart", UNIT, many=True),
    _rule("sudo systemctl reset-failed", UNIT, many=True),
    _rule("sudo systemctl daemon-reload"),
    _rule("sudo journalctl", SIZE),
    # These ask again themselves, and show what they'd change. None gets a -y here.
    _rule("sudo dnf upgrade"),
    _rule("sudo dnf upgrade", PACKAGE, many=True),
    _rule("sudo dnf upgrade --security"),
    _rule("sudo dnf autoremove"),
    _rule("sudo dnf clean all"),
    _rule("sudo dnf install", PACKAGE, many=True),
    _rule("sudo apt update"),
    _rule("sudo apt upgrade"),
    _rule("sudo apt full-upgrade"),
    _rule("sudo apt autoremove"),
    _rule("sudo apt install", PACKAGE, many=True),
    _rule("sudo apt-get clean"),
    _rule("sudo apt --fix-broken install"),
    _rule("sudo dpkg --configure -a"),
    _rule("podman system prune"),
    _rule("docker system prune"),
    _rule("sudo podman system prune"),
    _rule("sudo docker system prune"),
)
# Stopping one of these over SSH could end the connection you're using to fix things.
_LIFELINES = re.compile(
    r"(?:sshd?|NetworkManager|systemd-networkd|systemd-resolved|wpa_supplicant|iwd|tailscaled"
    r"|firewalld|nftables|ufw)(?:@.*)?(?:\.\w+)?"
)
_BREAKS = {"stop", "disable", "restart"}


class NotAllowed(ValueError):
    """Why a command won't be run, in words for whoever asked."""


@dataclass(frozen=True)
class Applied:
    exit_code: int | None  # None if it never finished.
    said: str = ""


def _fits(rule: Rule, command: tuple[str, ...]) -> bool:
    words = rule.words
    if len(command) < len(words) or (len(command) > len(words) and not rule.many):
        return False
    for index, word in enumerate(command):
        expected = words[min(index, len(words) - 1)]
        if isinstance(expected, str):
            if word != expected:
                return False
        elif not expected.fullmatch(word):
            return False
    return True


def rule_for(command: tuple[str, ...]) -> Rule | None:
    """The rule that lets this command run, or None if Athena never runs it."""
    return next((rule for rule in RULES if _fits(rule, tuple(command))), None)


def cuts_connection(command: tuple[str, ...]) -> bool:
    """Could it end the SSH connection this is running over?"""
    return bool(
        os.environ.get("SSH_CONNECTION")
        and _BREAKS & set(command)
        and any(_LIFELINES.fullmatch(word) for word in command)
    )


def _program(name: str) -> str:
    """Where it is in the system's own folders. Never looked up on PATH, which anything can set."""
    found = probe.system_program(name)
    if not found:
        raise NotAllowed(f"{name} isn't installed here.")
    return found


def run(command: tuple[str, ...], person: bool) -> Applied:
    """Run one fix from the list. Raises NotAllowed for anything else, before running anything."""
    rule = rule_for(command)
    if rule is None:
        raise NotAllowed("Athena doesn't run that command. Copy it if you want it.")
    if not rule.small and not person:
        raise NotAllowed("Only a person at a terminal can apply this one.")
    if cuts_connection(command):
        raise NotAllowed("You're connected over SSH, and this could cut you off. Run it yourself.")
    env = {key: value for key, value in os.environ.items() if not key.startswith("LD_")}
    if command[0] == "sudo":
        # -k: a password typed a minute ago, for something else, isn't a yes to this.
        words = [_program("sudo"), "-k", "--", _program(command[1]), *command[2:]]
    else:
        words = [_program(command[0]), *command[1:]]
    try:
        if not rule.small:
            return Applied(subprocess.run(words, env=env, check=False).returncode)
        done = subprocess.run(
            words,
            env={**env, "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=TIMEOUT,
            check=False,
        )
        return Applied(done.returncode, agent_clean(done.stdout.decode("utf-8", "replace"), SHOWN))
    except subprocess.TimeoutExpired:
        return Applied(None, f"It didn't finish in {TIMEOUT} seconds, so it was stopped.")
    except OSError as exc:
        return Applied(None, f"It couldn't be started: {exc.strerror}")
