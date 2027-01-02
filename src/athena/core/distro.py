"""Which Linux this is, so install hints use the right package manager and package names.

It only reads /etc/os-release, which every current distribution has. It starts no processes.

Two answers are kept apart on purpose. The package manager follows the family a system says it's
like (ID_LIKE), so Rocky Linux gets dnf. Package names are only trusted for the distributions they
were checked on, since a derivative can name or split a package differently. A name Athena hasn't
checked is never guessed: that distribution gets "find the package" instead of "install X".
"""

from dataclasses import dataclass
from pathlib import Path

OS_RELEASE = (Path("/etc/os-release"), Path("/usr/lib/os-release"))

# The package manager for each family, and how a family is recognised in ID and ID_LIKE.
# Gentoo, Void and NixOS have managers Athena doesn't read yet, so hints there say "find it".
MANAGERS = {
    "fedora": "dnf",
    "debian": "apt",
    "arch": "pacman",
    "suse": "zypper",
    "alpine": "apk",
    "gentoo": "emerge",
    "void": "xbps",
    "nixos": "nix",
}
_FAMILY_IDS = {
    "fedora": {"fedora", "rhel", "centos", "rocky", "almalinux"},
    "debian": {"debian", "ubuntu"},
    "arch": {"arch"},
    "suse": {"suse", "opensuse", "opensuse-tumbleweed", "opensuse-leap", "sles"},
    "alpine": {"alpine"},
    "gentoo": {"gentoo"},
    "void": {"void"},
    "nixos": {"nixos"},
}
# Where package names were checked by hand: Fedora 45, Debian 13 with Ubuntu 24.04, Arch, and
# openSUSE Tumbleweed. Debian's and Arch's derivatives use their parents' packages, so they count.
_NAMES_FROM = {
    "fedora": {"fedora"},
    "debian": {"debian", "ubuntu"},
    "arch": {"arch"},
    "suse": {"opensuse-tumbleweed", "opensuse-slowroll"},
    "alpine": set(),
    "gentoo": set(),
    "void": set(),
    "nixos": set(),
}
_TRUST_LIKE = {"debian", "arch"}


@dataclass(frozen=True)
class Distro:
    name: str  # Its PRETTY_NAME, for showing. Empty when unknown.
    family: str | None  # A key of MANAGERS, or None.
    names: str | None  # Which checked package names apply, or None.

    @property
    def manager(self) -> str | None:
        return MANAGERS.get(self.family) if self.family else None


UNKNOWN = Distro("", None, None)


def parse(text: str) -> Distro:
    """os-release is shell-style KEY=value lines. Only the three keys needed are read."""
    values: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key in ("ID", "ID_LIKE", "PRETTY_NAME"):
            values[key] = value.strip().strip("\"'")
    own = values.get("ID", "").casefold()
    like = values.get("ID_LIKE", "").casefold().split()
    family = next(
        (name for name, ids in _FAMILY_IDS.items() if own in ids),
        next((name for name, ids in _FAMILY_IDS.items() if set(like) & ids), None),
    )
    names = None
    if (
        family
        and own in _NAMES_FROM[family]
        or family in _TRUST_LIKE
        and set(like) & _NAMES_FROM[family]
    ):
        names = family
    return Distro(values.get("PRETTY_NAME", own), family, names)


def current() -> Distro:
    for path in OS_RELEASE:
        try:
            return parse(path.read_text(encoding="utf-8", errors="replace")[:20_000])
        except OSError:
            continue
    return UNKNOWN


# The exact command each manager uses for each change to one package. Upgrading is `apt install
# --only-upgrade`, so apt never adds a package that wasn't there. pacman upgrades the whole system,
# since partial upgrades are unsafe there.
_VERBS = {
    "dnf": {
        "install": ("sudo", "dnf", "install"),
        "remove": ("sudo", "dnf", "remove"),
        "upgrade": ("sudo", "dnf", "upgrade"),
    },
    "apt": {
        "install": ("sudo", "apt", "install"),
        "remove": ("sudo", "apt", "remove"),
        "upgrade": ("sudo", "apt", "install", "--only-upgrade"),
    },
    "pacman": {
        "install": ("sudo", "pacman", "-S"),
        "remove": ("sudo", "pacman", "-R"),
        "upgrade": ("sudo", "pacman", "-Syu"),
    },
    "zypper": {
        "install": ("sudo", "zypper", "install"),
        "remove": ("sudo", "zypper", "remove"),
        "upgrade": ("sudo", "zypper", "update"),
    },
    "apk": {
        "install": ("sudo", "apk", "add"),
        "remove": ("sudo", "apk", "del"),
        "upgrade": ("sudo", "apk", "upgrade"),
    },
}


def command(verb: str, package: str, distro: Distro | None = None) -> tuple[str, ...]:
    """The argv for an `install`, `remove` or `upgrade` of one package here, or () if unknown.

    The package name must be one Athena has checked, since it goes into the command as it is.
    """
    base = _VERBS.get((distro or current()).manager or "", {}).get(verb, ())
    return (*base, package) if base else ()


def command_text(verb: str, package: str, distro: Distro | None = None) -> str:
    return " ".join(command(verb, package, distro))


def install_command(package: str, distro: Distro) -> str:
    return command_text("install", package, distro)


def install_hint(
    package: str, distro: Distro | None = None, families: tuple[str, ...] | None = None
) -> str:
    """How to install a package here, in words if its manager is unknown or its name isn't.

    `families` names the only families the package name is known for. Elsewhere it's named in
    words only, so a wrong name is never suggested.
    """
    machine = distro or current()
    if families is not None and machine.family not in families:
        return f"install {package} with your package manager"
    return install_command(package, machine) or f"install {package} with your package manager"


def find_package(program: str, distro: Distro) -> tuple[str, str]:
    """A command that finds which package has this program, and what to know before running it.

    The program name must already be checked as a plain name, since it goes into the command.
    """
    manager = distro.manager
    if manager == "dnf":
        return f"dnf provides '*/bin/{program}'", "It searches every package, so it can be slow."
    if manager == "apt":
        return (
            f"apt-file search --regexp '/bin/{program}$'",
            "This needs apt-file. Get it once with: sudo apt install apt-file && sudo apt-file "
            "update",
        )
    if manager == "pacman":
        return (
            f"pacman -F {program}",
            "This searches pacman's file lists. Download them once with: sudo pacman -Fy",
        )
    if manager == "zypper":
        return (
            f"zypper search --file-list /usr/bin/{program}",
            "It searches the lists of files in every package.",
        )
    return "", ""
