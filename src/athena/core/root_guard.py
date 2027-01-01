"""Stops Athena running as root by accident.

Athena parses files from strangers, so a bug in a decoder would start out with full control of the
machine. Running as root also leaves files owned by root in your folders. Nothing Athena does needs
it yet, so it refuses, and says how to override that.
"""

import os

from athena.core.distro import install_hint

ALLOW_FLAG = "--allow-root"
_HELP_FLAGS = {"-h", "--help"}
# These read challenge files, including any section you've added, as the TUI can too. With root, a
# sandbox is required for them: without one, a crafted file would have full root.
_SAFE_WITHOUT_SANDBOX = {
    "agent",
    "ask",
    "decode",
    "explain",
    "indicators",
    "osint",
    "cmd",
    "overview",
    "packages",
    "system",
    "update",
    "web",
    "wordlists",
}
REFUSED = (
    "Athena won't run as root. It reads files from strangers, so a bug in a decoder could take "
    "over your machine, and it could leave files owned by root in your folders. Run it again "
    "without sudo. If you're sure, for example inside a container, start with: "
    "athena --allow-root"
)
NEEDS_SANDBOX = (
    "Athena won't read files as root without its sandbox, because a crafted file could then take "
    f"over your machine. Install bubblewrap ({install_hint('bubblewrap')}), or run it without sudo."
)


def _only_shows_text(arguments: list[str]) -> bool:
    """Help and lessons are all that's safe without asking.

    Help has to be last with no other options before it, since `--flag-prefix --help` would read
    --help as the prefix and run the scan.
    """
    if arguments[:1] == ["schema"]:
        return True
    if arguments[:1] == ["collect"]:
        return True  # What it's for. It only reads, and it's the one command made for root.
    if arguments[:1] == ["explain"]:
        return not any(word.startswith("-") for word in arguments[1:]) or (
            arguments[-1] in _HELP_FLAGS
        )
    if arguments and arguments[-1] in _HELP_FLAGS:
        return not any(word.startswith("-") for word in arguments[:-1])
    return False


def refusal(arguments: list[str], sandbox_available=None) -> str | None:
    """Why this command can't run now, or None if it can. Only the first word can be the override.

    `sandbox_available` is a function, so the sandbox is only checked when it matters.
    """
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return None
    if arguments[:1] != [ALLOW_FLAG]:
        return None if _only_shows_text(arguments) else REFUSED
    rest = arguments[1:]
    if rest[:1] and rest[0] in _SAFE_WITHOUT_SANDBOX:
        return None
    if sandbox_available is None:
        from athena.core import sandbox

        sandbox_available = sandbox.available
    return None if sandbox_available() else NEEDS_SANDBOX
