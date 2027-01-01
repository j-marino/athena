"""`athena collect`: a person runs this with sudo to gather what only root can read.

It's deliberately small. It runs a fixed list of read-only commands, reads a few files, and saves
one snapshot owned by the person who ran sudo, then exits. It never parses challenge files, never
keeps password hashes, never reads private keys, and changes nothing.
"""

import json
import os
import pwd
import stat
from datetime import UTC, datetime
from pathlib import Path

from athena.domains.system.overview.collect import ROOT_SCHEMA, collected_file, read_keys
from athena.safety import probe

LOGIN_SHELL_EXCLUDES = ("nologin", "false", "sync", "shutdown", "halt")
MIN_LOGIN_UID = 1000
MAX_USERS = 200


def login_accounts() -> list[pwd.struct_passwd]:
    found = []
    for account in pwd.getpwall()[:2000]:
        shell_ok = not account.pw_shell.endswith(LOGIN_SHELL_EXCLUDES)
        if shell_ok and (account.pw_uid == 0 or account.pw_uid >= MIN_LOGIN_UID):
            found.append(account)
    return found[:MAX_USERS]


def empty_password_accounts(shadow: Path = Path("/etc/shadow")) -> list[str]:
    """Names of accounts with an empty password. Hashes are never kept, printed or returned."""
    names = []
    try:
        with open(shadow, encoding="utf-8", errors="replace") as source:
            for line in source:
                fields = line.split(":", 2)
                if len(fields) >= 2 and fields[1] == "":
                    names.append(fields[0])
    except OSError:
        pass
    return names


def _keys_of(account: pwd.struct_passwd) -> list[dict] | None:
    """Read as that account, so a link it placed can't reach anything it couldn't read itself."""
    file = Path(account.pw_dir) / ".ssh" / "authorized_keys"
    if os.geteuid() != 0:
        return read_keys(file)
    os.setegid(account.pw_gid)
    os.seteuid(account.pw_uid)
    try:
        return read_keys(file)
    finally:
        os.seteuid(0)
        os.setegid(0)


def gather() -> dict:
    sshd = probe.run_as_root(("sshd", "-T"))
    ports = probe.run_as_root(("ss", "-H", "-tulnp"))
    nft = probe.run_as_root(("nft", "list", "ruleset"))
    ufw = probe.run_as_root(("ufw", "status", "verbose"))
    # Only kept when they answered, so "no rules" and "couldn't ask" stay different.
    firewalls = {name: result.stdout for name, result in (("nft", nft), ("ufw", ufw)) if result.ok}
    accounts = login_accounts()
    sudo_rules = {}
    for account in accounts:
        rules = probe.run_as_root(("sudo", "-l", "-U", account.pw_name))
        if rules.ok:
            sudo_rules[account.pw_name] = rules.stdout[:8000]
    return {
        "schema": ROOT_SCHEMA,
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "sshd": sshd.stdout if sshd.ok else "",
        "ports": ports.stdout if ports.ok else "",
        "sudo_rules": sudo_rules,
        "keys": {account.pw_name: _keys_of(account) for account in accounts},
        "empty_passwords": empty_password_accounts(),
        **firewalls,
    }


class CollectError(Exception):
    """Collecting can't go ahead."""


def _invoker() -> pwd.struct_passwd | None:
    uid = os.environ.get("SUDO_UID", "")
    if not uid.isdecimal() or int(uid) == 0:
        return None
    try:
        return pwd.getpwuid(int(uid))
    except KeyError:
        return None


def save(data: dict, invoker: pwd.struct_passwd) -> Path:
    """Write as the person, not as root, so nothing in their folders can redirect it."""
    os.setegid(invoker.pw_gid)
    os.seteuid(invoker.pw_uid)
    try:
        file = collected_file(Path(invoker.pw_dir))
        file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = file.with_name(f".{file.name}.{os.getpid()}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(temporary, flags, 0o600), "w", encoding="utf-8") as output:
            json.dump(data, output, indent=1, sort_keys=True)
        os.replace(temporary, file)
        return file
    finally:
        os.seteuid(0)
        os.setegid(0)


def forget() -> bool:
    file = collected_file()
    try:
        if stat.S_ISREG(file.lstat().st_mode):
            file.unlink()
            return True
    except OSError:
        pass
    return False


def run(print_only: bool = False) -> tuple[dict, Path | None]:
    if os.geteuid() != 0:
        raise CollectError(
            'This reads what only root can, so it needs sudo: sudo "$(which athena)" collect'
        )
    data = gather()
    invoker = _invoker()
    if print_only or invoker is None:
        return data, None
    return data, save(data, invoker)
