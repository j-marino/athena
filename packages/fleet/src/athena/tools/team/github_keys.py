"""The SSH keys a GitHub user publishes, fetched once over HTTPS, when a person invites them.

Only `athena team invite NAME --github USER` asks for them, and a person confirms each fingerprint
before anything is saved. The request holds nothing about this machine, the project or a person:
one fixed host, a generic User-Agent, and no redirects, cookies or credentials.
"""

import http.client
import re
import urllib.error
import urllib.request

from athena.domains.fleet import team

HOST = "https://github.com"
TIMEOUT = 10
MAX_BYTES = 64 * 1024
MAX_NAME = 39
USER_AGENT = "athena-team/1"
_USER = re.compile(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*")


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect is refused, so the answer can only come from the address that was asked."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def username(text: str) -> str:
    """A GitHub name: letters and digits, with single hyphens between them, at most 39."""
    if len(text) > MAX_NAME or not _USER.fullmatch(text):
        raise team.TeamError("A GitHub name is letters and digits, with single hyphens, up to 39.")
    return text


def keys_url(github: str) -> str:
    return f"{HOST}/{username(github)}.keys"


def request(github: str, opener) -> str:
    """The text GitHub publishes for this name, through `opener`: urllib's, or a test's."""
    url = keys_url(github)
    try:
        with opener.open(url, timeout=TIMEOUT) as answer:
            status, data = answer.status, answer.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            raise team.TeamError(
                f"GitHub redirected {github}'s keys. Athena doesn't follow redirects."
            ) from None
        raise team.TeamError(f"GitHub answered {exc.code} for {github}. Check the name.") from None
    except (OSError, http.client.HTTPException):
        raise team.TeamError(
            f"Couldn't reach GitHub for {github}'s keys. Nothing was added."
        ) from None
    if status != 200:
        raise team.TeamError(f"GitHub answered {status} for {github}. Nothing was added.")
    if len(data) > MAX_BYTES:
        raise team.TeamError(f"GitHub's answer for {github} is too large to be keys.")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise team.TeamError(f"GitHub's answer for {github} isn't text.") from None


def fetch(github: str) -> str:
    """Ask GitHub once, for this name's published keys."""
    opener = urllib.request.build_opener(_NoRedirects)
    opener.addheaders = [("User-Agent", USER_AGENT), ("Accept", "text/plain")]
    return request(github, opener)


def ed25519_keys(text: str) -> list[str]:
    """Each ssh-ed25519 key in the answer, in order, once. A line that starts with anything else,
    such as an option, is skipped whole. Of a kept line only the type and the key are used."""
    found: list[str] = []
    for line in text.splitlines():
        words = line.split()
        if len(words) < 2 or words[0] != "ssh-ed25519":
            continue
        try:
            key = team.public_key(line)
        except team.TeamError:
            continue
        if key not in found:
            found.append(key)
    return found
