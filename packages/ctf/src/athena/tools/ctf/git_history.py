"""Reads a challenge's git history, where "deleted" secrets usually still are.

git runs in Athena's sandbox, with the repository read-only. A repository's own config can make
git run programs, so hooks, fsmonitor, external diffs, textconv and pagers are all switched off.
"""

import re
import shutil
from collections.abc import Iterator
from pathlib import Path

from athena.core import sandbox
from athena.core.findings import Finding
from athena.core.sanitize import sanitize, strip_ansi
from athena.domains.ctf import layers
from athena.domains.ctf.flags import find_flags

MAX_LINES = 600
SECRET = re.compile(r"(?i)pass(word)?|secret|token|api[_-]?key|private|credential|flag|admin")
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{16,}")
SCRIPT = r"""
cd {repo} || exit 1
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_PAGER=cat GIT_TERMINAL_PROMPT=0
g() {
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat \
        -c safe.directory='*' -c diff.external= "$@"
}
echo "== commits"
g log --all --format='%h %ad %s' --date=short -n 80
echo "== stashes"
g stash list
echo "== changes"
g log --all -p --no-ext-diff --no-textconv --format='commit %h %s' -n 80 \
    | grep -E '^(commit |-[^-]|\+[^+])' | head -n 1500
"""


def read(repo: Path, relative: str, prefix: str) -> Iterator[Finding]:
    if shutil.which("git") is None or not sandbox.available():
        return
    script = SCRIPT.replace("{repo}", sandbox.inside_path(repo))
    result = sandbox.run(script, repo, timeout=60)
    if result.exit_code is None:
        return
    text = sanitize(strip_ansi(result.output))
    commits, stashes, changes = _sections(text)
    if not commits:
        return
    where = f"git -C '{repo}'"
    yield Finding(
        relative,
        "clue",
        "forensics",
        f"Its history has {len(commits)} commit{'s' if len(commits) != 1 else ''}",
        "\n".join(commits[:30])
        + "\nRead the messages: one like 'remove secrets' says exactly where to look. Earlier "
        "versions of every file are still in the history.",
        (f"{where} log --all --oneline", f"{where} show COMMIT"),
        rule="ctf.git.history",
    )
    if stashes:
        yield Finding(
            relative,
            "clue",
            "forensics",
            "It has stashed changes",
            "\n".join(stashes[:10]) + "\nStashes are saved work that isn't in any commit.",
            (f"{where} stash show -p",),
        )
    commit = ""
    removed = 0
    for line in changes[:MAX_LINES]:
        if line.startswith("commit "):
            commit = line.removeprefix("commit ")
            continue
        if line.startswith("-") and SECRET.search(line) and removed < 8:
            removed += 1
            yield Finding(
                relative,
                "clue",
                "forensics",
                f"A commit removed this: {line[1:].strip()[:60]}",
                f"{line[1:].strip()}\nRemoved in commit {commit}\nDeleting a line in a new "
                "commit doesn't remove it from the old ones.",
                (f"{where} log --all -p -S {line[1:].strip()[:30]!r}",),
                rule="ctf.git.removed_secret",
            )
    seen = set()
    history = "\n".join(changes).encode("utf-8", "replace")
    for hit in find_flags(history, prefix, try_xor=False):
        seen.add(hit.value)
        yield Finding(
            relative,
            "flag",
            "forensics",
            sanitize(hit.value),
            f"Found in the git history, as {hit.how}. Check it before submitting.",
        )
    for line in changes:
        for token in _TOKEN.findall(line):
            steps = layers.peel(token, prefix)
            flag = layers.flag_in(steps, prefix)
            if flag and flag not in seen:
                seen.add(flag)
                yield Finding(
                    relative,
                    "flag",
                    "forensics",
                    sanitize(flag),
                    "Found in the git history.\n" + sanitize(layers.describe(steps)),
                )


def _sections(text: str) -> tuple[list[str], list[str], list[str]]:
    parts: dict[str, list[str]] = {"commits": [], "stashes": [], "changes": []}
    current = None
    for line in text.splitlines():
        if line.startswith("== "):
            current = line[3:].strip()
            continue
        if current in parts and line.strip():
            parts[current].append(line)
    return parts["commits"], parts["stashes"], parts["changes"]
