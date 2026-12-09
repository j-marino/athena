"""Whether a level is solved, judged by the state things ended up in, never by what was typed.

Each check runs a fixed command in a separate read-only sandbox. Values from a level go in as single
arguments, and are never pasted into a shell. A repository can run programs when git reads it, so
git runs with that turned off too, and never on your real system.
"""

import re
from collections.abc import Callable

from athena.core import sandbox

_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/@~^{}-]{0,200}")
_PATH_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
LOGIC = {"not", "any"}


class CheckError(Exception):
    """A check in a level isn't valid."""


Runner = Callable[[list[str]], sandbox.RunResult]


def _path(value: object) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith(("/", "-"))
        or ".." in value.split("/")
        or _PATH_CONTROL.search(value)
    ):
        raise CheckError(f"Not a usable path in a check: {value!r}")
    return value


def _ref(value: object) -> str:
    if not isinstance(value, str) or not _REF.fullmatch(value):
        raise CheckError(f"Not a usable git name in a check: {value!r}")
    return value


def _git(run: Runner, repo: str, *arguments: str) -> sandbox.RunResult:
    base = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]
    return run([*base, "-C", f"{sandbox.LAB_DIR}/{repo}", *arguments])


def _resolves(run: Runner, repo: str, ref: str) -> bool:
    done = _git(run, repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    return done.exit_code == 0


def _subject(run: Runner, repo: str, ref: str) -> str | None:
    done = _git(run, repo, "log", "-1", "--format=%s", ref, "--")
    return done.output.strip() if done.exit_code == 0 else None


def _branch_exists(run, check):
    return _resolves(run, check["repo"], f"refs/heads/{check['branch']}")


def _branch_top_subject(run, check):
    return _subject(run, check["repo"], f"refs/heads/{check['branch']}") == check["subject"]


def _ref_subject(run, check):
    return _subject(run, check["repo"], check["ref"]) == check["subject"]


def _current_branch(run, check):
    done = _git(run, check["repo"], "symbolic-ref", "--quiet", "--short", "HEAD")
    return done.exit_code == 0 and done.output.strip() == check["branch"]


def _commit_count(run, check):
    done = _git(run, check["repo"], "rev-list", "--count", check.get("ref", "HEAD"), "--")
    return done.exit_code == 0 and done.output.strip() == str(check["count"])


def _file_at(run, check):
    done = _git(run, check["repo"], "show", f"{check['ref']}:{check['path']}")
    if "exists" in check and (done.exit_code == 0) != check["exists"]:
        return False
    if "contains" in check:
        return done.exit_code == 0 and check["contains"] in done.output
    return True


def _clean(run, check):
    done = _git(run, check["repo"], "status", "--porcelain")
    return done.exit_code == 0 and not done.output.strip()


def _path_status(run, check):
    """Two letters from git status: staged, then not staged, like 'M ' or ' M' or '??'."""
    done = _git(run, check["repo"], "status", "--porcelain", "--", check["path"])
    return done.exit_code == 0 and done.output[:2] == check["status"].ljust(2)[:2]


def _is_ancestor(run, check):
    done = _git(run, check["repo"], "merge-base", "--is-ancestor", check["ancestor"], check["of"])
    return done.exit_code == 0


def _no_conflict(run, check):
    done = _git(run, check["repo"], "ls-files", "--unmerged")
    return done.exit_code == 0 and not done.output.strip()


def _in_history(run, check):
    done = _git(run, check["repo"], "log", "--format=%s", check.get("ref", "HEAD"), "--")
    return done.exit_code == 0 and check["subject"] in done.output.splitlines()


def _file_exists(run, check):
    return run(["test", "-e", f"{sandbox.LAB_DIR}/{check['path']}"]).exit_code == 0


def _file_contains(run, check):
    done = run(["cat", "--", f"{sandbox.LAB_DIR}/{check['path']}"])
    return done.exit_code == 0 and check["text"] in done.output


def _not(run, check):
    return not evaluate(run, check["check"])


def _any(run, check):
    return any(evaluate(run, item) for item in check["checks"])


_PATHS = ("repo", "path")
_REFS = ("ref", "branch", "ancestor", "of")
_TYPES: dict[str, tuple[Callable, tuple[str, ...]]] = {
    "git.branch_exists": (_branch_exists, ("repo", "branch")),
    "git.branch_top_subject": (_branch_top_subject, ("repo", "branch", "subject")),
    "git.ref_subject": (_ref_subject, ("repo", "ref", "subject")),
    "git.current_branch": (_current_branch, ("repo", "branch")),
    "git.commit_count": (_commit_count, ("repo", "count")),
    "git.file_at": (_file_at, ("repo", "ref", "path")),
    "git.clean": (_clean, ("repo",)),
    "git.path_status": (_path_status, ("repo", "path", "status")),
    "git.is_ancestor": (_is_ancestor, ("repo", "ancestor", "of")),
    "git.no_conflict": (_no_conflict, ("repo",)),
    "git.in_history": (_in_history, ("repo", "subject")),
    "file.exists": (_file_exists, ("path",)),
    "file.contains": (_file_contains, ("path", "text")),
    "not": (_not, ("check",)),
    "any": (_any, ("checks",)),
}


def validate(check: object) -> None:
    """Refuse an unknown check type, a missing value, or a value that isn't safe to pass."""
    if not isinstance(check, dict) or check.get("type") not in _TYPES:
        raise CheckError(f"Unknown check: {check!r}")
    _function, required = _TYPES[check["type"]]
    missing = [name for name in required if name not in check]
    if missing:
        raise CheckError(f"{check['type']} needs {', '.join(missing)}.")
    for name in _PATHS:
        if name in check and not (name == "repo" and check[name] == "."):
            _path(check[name])
    for name in _REFS:
        if name in check:
            _ref(check[name])
    if check["type"] == "not":
        validate(check["check"])
    if check["type"] == "any":
        for item in check["checks"]:
            validate(item)


def evaluate(run: Runner, check: dict) -> bool:
    return bool(_TYPES[check["type"]][0](run, check))
