"""What a team's invite and key line say. Nothing here reads a file or reaches a network."""

import base64
import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

INVITE = "athena-team/1"
OWNER, MEMBER = "owner", "member"
MAX_KEYS = 5
_NAME = re.compile(r"[a-z][a-z0-9-]{0,19}")
_PROJECT = re.compile(r"[0-9a-f]{24}")
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")
_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")
_KEY = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]{68}")
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
_LENGTH = re.compile(r"([1-9][0-9]{0,2})([hd])")
_PROGRAM = re.compile(r"/[A-Za-z0-9._/+-]+")
MAX_DAYS = 30


class TeamError(ValueError):
    """What's wrong, in words for a person."""


@dataclass(frozen=True)
class Invite:
    host: str
    port: int
    user: str
    project: str
    name: str
    until: datetime
    hostkey: str
    fingerprints: tuple[str, ...] = ()


def name(text: str) -> str:
    if not _NAME.fullmatch(text) or text in ("person", "local"):
        raise TeamError("A name is a letter, then up to 19 small letters, digits or hyphens.")
    return text


def project(text: str) -> str:
    if not _PROJECT.fullmatch(text):
        raise TeamError("That isn't a project's id.")
    return text


def public_key(text: str) -> str:
    """Just the type and the key. Whatever follows is a comment, and could say anything."""
    key = " ".join(text.split()[:2])
    if not _KEY.fullmatch(key):
        raise TeamError("That isn't an ed25519 public key. They get one with: athena team key")
    return key


def public_keys(keys: str | Iterable[str]) -> list[str]:
    """Each key's type and key, once, in order. A member has one to MAX_KEYS of them."""
    items = [keys] if isinstance(keys, str) else list(keys)
    found: list[str] = []
    for item in items:
        key = public_key(item)
        if key not in found:
            found.append(key)
    if not 0 < len(found) <= MAX_KEYS:
        raise TeamError(f"Give from 1 to {MAX_KEYS} ed25519 keys.")
    return found


def fingerprint_of(text: str) -> str:
    """The SHA256 fingerprint `ssh-keygen -l` shows, worked out here. Empty if it isn't a key."""
    try:
        key = public_key(text)
    except TeamError:
        return ""
    digest = hashlib.sha256(base64.b64decode(key.split()[1])).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def member_keys(entry: dict) -> list[str]:
    """A member's keys. Members written before several keys were allowed have one, as "key"."""
    if isinstance(entry.get("keys"), list):
        return [str(key) for key in entry["keys"]]
    return [str(entry.get("key", ""))]


def until(length: str, now: datetime | None = None) -> datetime:
    found = _LENGTH.fullmatch(length)
    hours = int(found[1]) * (24 if found[2] == "d" else 1) if found else 0
    if not 0 < hours <= MAX_DAYS * 24:
        raise TeamError(f"Say how long as 24h or 3d, and at most {MAX_DAYS}d.")
    return (now or datetime.now(UTC)).replace(microsecond=0) + timedelta(hours=hours)


def address(host: str, port: int) -> tuple[str, int]:
    """Where a hub is: a host name or address, and a port. Checked, and nothing is contacted."""
    if not isinstance(host, str) or not _HOST.fullmatch(host) or not 0 < port < 65536:
        raise TeamError("The hub's address or port isn't usable.")
    return host, port


def _when(text: str) -> datetime:
    try:
        return datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise TeamError("The invite's end time isn't one.") from exc


def stamp(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y%m%d%H%M%SZ")


def _checked(invite: Invite) -> Invite:
    name(invite.name)
    project(invite.project)
    public_key(invite.hostkey)
    if not _HOST.fullmatch(invite.host) or not _USER.fullmatch(invite.user):
        raise TeamError("The hub's address or account isn't usable.")
    if not 0 < invite.port < 65536:
        raise TeamError("The hub's port isn't one.")
    if len(invite.fingerprints) > MAX_KEYS or not all(
        _FINGERPRINT.fullmatch(item) for item in invite.fingerprints
    ):
        raise TeamError("The invite's key fingerprints aren't usable.")
    return invite


def invite_text(invite: Invite) -> str:
    """One line to send by any chat. It holds no secret: only the invited key opens the door."""
    _checked(invite)
    allowed = f" keys={','.join(invite.fingerprints)}" if invite.fingerprints else ""
    return (
        f"{INVITE} host={invite.host} port={invite.port} user={invite.user} "
        f"project={invite.project} name={invite.name} until={stamp(invite.until)} "
        f"hostkey={invite.hostkey.split()[1]}{allowed}"
    )


def read_invite(text: str) -> Invite:
    first, *rest = text.split()[:20] or [""]
    fields = dict(word.partition("=")[::2] for word in rest)
    wanted = {"host", "port", "user", "project", "name", "until", "hostkey"}
    optional = {"keys"}
    if (
        first != INVITE
        or not wanted <= set(fields) <= wanted | optional
        or len(rest) != len(fields)
    ):
        raise TeamError("That isn't a whole invite. Copy the line that starts athena-team/1.")
    if not fields["port"].isascii() or not fields["port"].isdigit():
        raise TeamError("The hub's port isn't one.")
    allowed = tuple(fields["keys"].split(",")) if "keys" in fields else ()
    return _checked(
        Invite(
            fields["host"],
            int(fields["port"][:6]),
            fields["user"],
            fields["project"],
            fields["name"],
            _when(fields["until"]),
            f"ssh-ed25519 {fields['hostkey']}",
            allowed,
        )
    )


def mark(project_id: str, member: str) -> str:
    """The comment that ends a key line of Athena's, and the only thing it's found by."""
    return f"athena-team:{project(project_id)}:{name(member)}"


def key_line(program: str, project_id: str, member: str, key: str, end: datetime) -> str:
    """The line that lets a key ask the board, and do nothing else, until a time."""
    if not _PROGRAM.fullmatch(program):
        raise TeamError(f"Athena's own path has characters that aren't safe here: {program}")
    command = f"{program} team serve-one --project {project(project_id)} --as {name(member)}"
    return (
        f'restrict,expiry-time="{stamp(end)}",command="{command}" '
        f"{public_key(key)} {mark(project_id, member)}"
    )


def with_lines(text: str, lines: Iterable[str]) -> str:
    """A keys file with these lines added at its end. Every other line stays exactly as it was."""
    for line in lines:
        text += ("\n" if text and not text.endswith("\n") else "") + line + "\n"
    return text


def without(text: str, project_id: str, member: str) -> str:
    """The keys file with every line of this member's removed, whichever of their keys it's for."""
    end = " " + mark(project_id, member)
    return "".join(row for row in text.splitlines(True) if not row.rstrip("\r\n").endswith(end))


def ago(seconds: float) -> str:
    """How long since someone was heard from. It never says they've gone: nobody knows that."""
    minutes = max(0, int(seconds // 60))
    if minutes < 1:
        return "just now"
    if minutes < 120:
        return f"{minutes} min ago"
    return f"{minutes // 60} h ago" if minutes < 48 * 60 else f"{minutes // 1440} days ago"
