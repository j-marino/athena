"""Whether a level is solved, judged by the state things ended up in, never by what was typed.

Each check runs a fixed command in a separate read-only sandbox. Values from a level go in as single
arguments, and are never pasted into a shell. A repository can run programs when git reads it, so
git runs with that turned off too, and never on your real system.

Some things can't be seen from a separate sandbox: what's listening on a port, which processes are
running. Those checks ask a small helper inside the level's own running lab (see netlab.py). A
learner can kill or fool the helper, but that only ever affects their own game.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from athena.core import sandbox

_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/@~^{}-]{0,200}")
_PATH_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_MODE = re.compile(r"[0-7]{3,4}")
_PROCESS = re.compile(r"[A-Za-z0-9._-]{1,15}")
_URL = re.compile(r"https?://[A-Za-z0-9.:/_?&=%-]{1,300}")
MAX_CHECK_SECONDS = 10
DEFAULT_CHECK_SECONDS = 5
MAX_CHECK_SCRIPT = 4000
MAX_PATTERN = 300
ANSWER_FILE = f"{sandbox.LAB_SECRET_DIR}/answer"


class CheckError(Exception):
    """A check in a level isn't valid."""


Call = Callable[[list[str]], sandbox.RunResult]


@dataclass
class Runner:
    """What a check runs things with: a read-only sandbox, and the running lab if there is one."""

    static: Call
    live: Call | None = None
    given: str | None = None  # What the learner said with 'game answer', if anything.

    def __call__(self, argv: list[str]) -> sandbox.RunResult:
        return self.static(argv)

    def inside(self, argv: list[str]) -> sandbox.RunResult | None:
        return self.live(argv) if self.live is not None else None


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


def _in_lab(relative: str) -> str:
    return f"{sandbox.LAB_DIR}/{relative}"


def _git(run: Runner, repo: str, *arguments: str) -> sandbox.RunResult:
    base = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]
    return run([*base, "-C", _in_lab(repo), *arguments])


def _resolves(run: Runner, repo: str, ref: str) -> bool:
    done = _git(run, repo, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    return done.exit_code == 0


def _subject(run: Runner, repo: str, ref: str) -> str | None:
    done = _git(run, repo, "log", "-1", "--format=%s", ref, "--")
    return done.output.strip() if done.exit_code == 0 else None


def _branch_exists(run, check):
    return _resolves(run, check["repo"], f"refs/heads/{check['branch']}")


def _ref_exists(run, check):
    return _resolves(run, check["repo"], check["ref"])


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


def _merge_count(run, check):
    ref = check.get("ref", "HEAD")
    done = _git(run, check["repo"], "rev-list", "--merges", "--count", ref, "--")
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


def _stash_count(run, check):
    done = _git(run, check["repo"], "stash", "list", "--format=%gd")
    return done.exit_code == 0 and len(done.output.splitlines()) == check["count"]


def _ignored(run, check):
    return _git(run, check["repo"], "check-ignore", "-q", "--", check["path"]).exit_code == 0


def _tracked(run, check):
    done = _git(run, check["repo"], "ls-files", "--error-unmatch", "--", check["path"])
    return done.exit_code == 0


def _text_in_history(run, check):
    """Whether any commit reachable from any name ever added or removed this text."""
    done = _git(run, check["repo"], "log", "--all", "--format=%h", "-S", check["text"])
    return done.exit_code == 0 and bool(done.output.strip())


def _file_exists(run, check):
    return run(["test", "-e", _in_lab(check["path"])]).exit_code == 0


def _file_absent(run, check):
    # -L too, so that a link pointing nowhere still counts as being there.
    target = _in_lab(check["path"])
    return run(["bash", "-c", '[ ! -e "$1" ] && [ ! -L "$1" ]', "_", target]).exit_code == 0


def _file_contains(run, check):
    done = run(["cat", "--", _in_lab(check["path"])])
    return done.exit_code == 0 and check["text"] in done.output


def _file_equals(run, check):
    done = run(["cat", "--", _in_lab(check["path"])])
    return done.exit_code == 0 and done.output.strip() == check["text"].strip()


def _file_mode(run, check):
    done = run(["stat", "-c", "%a", "--", _in_lab(check["path"])])
    return done.exit_code == 0 and done.output.strip() == check["mode"].lstrip("0")


def _is_symlink(run, check):
    done = run(["readlink", "--", _in_lab(check["path"])])
    if done.exit_code != 0:
        return False
    return "target" not in check or done.output.strip() == check["target"]


def _same_file(run, check):
    """Whether two names are hard links to one file."""
    done = run(["stat", "-c", "%i", "--", _in_lab(check["path"]), _in_lab(check["other"])])
    numbers = done.output.split()
    return done.exit_code == 0 and len(numbers) == 2 and numbers[0] == numbers[1]


def _executable(run, check):
    return run(["test", "-x", _in_lab(check["path"])]).exit_code == 0


def _answer(run, check):
    """Compare what the learner said with what setup worked out, kept where they can't see it."""
    if run.given is None:
        return False
    done = run(["cat", "--", ANSWER_FILE])
    return done.exit_code == 0 and done.output.strip() == run.given.strip()


def _answer_matches(run, check):
    """What the learner said, against a pattern. Nothing runs, so a read level can use this too."""
    if run.given is None:
        return False
    return re.fullmatch(check["pattern"], run.given.strip(), re.IGNORECASE) is not None


_SQL_RUNNER = """
import sqlite3, sys
# immutable, because the folder is read-only here and sqlite would otherwise want to lock the file.
db = sqlite3.connect(f"file:{sys.argv[1]}?immutable=1", uri=True)
for row in db.execute(sys.argv[2]):
    print("|".join("" if value is None else str(value) for value in row))
"""


def _sql_query(run, check):
    """Ask a database something, with rows printed as a|b, the way the sqlite3 program does."""
    done = run(["python3", "-c", _SQL_RUNNER, _in_lab(check["db"]), check["sql"]])
    return _output_matches(done, check)


def _output_matches(done: sandbox.RunResult | None, check: dict) -> bool:
    if done is None or done.exit_code != check.get("exit", 0):
        return False
    if "output" in check and done.output.strip() != check["output"].strip():
        return False
    return "contains" not in check or check["contains"] in done.output


def _timed(check: dict, argv: list[str]) -> list[str]:
    seconds = min(int(check.get("timeout", DEFAULT_CHECK_SECONDS)), MAX_CHECK_SECONDS)
    return ["timeout", "-k", "1", str(seconds), *argv]


def _cmd(run, check):
    return _output_matches(run(_timed(check, check["argv"])), check)


def _script(run, check):
    """A level's own bash, for what fixed checks can't say, like running a script on hidden input.

    The folder is read-only here, and anything it writes in /tmp is thrown away straight after.
    """
    return _output_matches(run(_timed(check, ["bash", "-c", check["script"]])), check)


def _live_script(run, check):
    """The same, but inside the running lab. The learner's answer is passed in as $1."""
    if check.get("answer") and run.given is None:
        return False
    argv = ["bash", "-c", check["script"], "live-check", run.given or ""]
    return _output_matches(run.inside(_timed(check, argv)), check)


def _net_listening(run, check):
    done = run.inside(["ss", "-ltnH"])
    if done is None or done.exit_code != 0:
        return False
    lines = [line.split() for line in done.output.splitlines()]
    return str(check["port"]) in {w[3].rsplit(":", 1)[-1] for w in lines if len(w) > 3}


def _net_http(run, check):
    """Ask for a URL from inside the lab, as the learner's own shell would."""
    fetch = ["curl", "-sS", "--noproxy", "*", "--max-time", "3", "-w", "\n%{http_code}"]
    done = run.inside([*fetch, check["url"]])
    if done is None or done.exit_code != 0:
        return False
    body, _, status = done.output.rpartition("\n")
    if "status" in check and status.strip() != str(check["status"]):
        return False
    return "contains" not in check or check["contains"] in body


def _process_running(run, check):
    done = run.inside(["pgrep", "-x", "--", check["name"]])
    return done is not None and done.exit_code == 0


def _not(run, check):
    return not evaluate(run, check["check"])


def _any(run, check):
    return any(evaluate(run, item) for item in check["checks"])


_PATHS = ("repo", "path", "other", "db")
_REFS = ("ref", "branch", "ancestor", "of")
_TYPES: dict[str, tuple[Callable, tuple[str, ...]]] = {
    "git.branch_exists": (_branch_exists, ("repo", "branch")),
    "git.ref_exists": (_ref_exists, ("repo", "ref")),
    "git.branch_top_subject": (_branch_top_subject, ("repo", "branch", "subject")),
    "git.ref_subject": (_ref_subject, ("repo", "ref", "subject")),
    "git.current_branch": (_current_branch, ("repo", "branch")),
    "git.commit_count": (_commit_count, ("repo", "count")),
    "git.merge_count": (_merge_count, ("repo", "count")),
    "git.file_at": (_file_at, ("repo", "ref", "path")),
    "git.clean": (_clean, ("repo",)),
    "git.path_status": (_path_status, ("repo", "path", "status")),
    "git.is_ancestor": (_is_ancestor, ("repo", "ancestor", "of")),
    "git.no_conflict": (_no_conflict, ("repo",)),
    "git.in_history": (_in_history, ("repo", "subject")),
    "git.stash_count": (_stash_count, ("repo", "count")),
    "git.ignored": (_ignored, ("repo", "path")),
    "git.tracked": (_tracked, ("repo", "path")),
    "git.text_in_history": (_text_in_history, ("repo", "text")),
    "file.exists": (_file_exists, ("path",)),
    "file.absent": (_file_absent, ("path",)),
    "file.contains": (_file_contains, ("path", "text")),
    "file.equals": (_file_equals, ("path", "text")),
    "file.mode": (_file_mode, ("path", "mode")),
    "file.is_symlink": (_is_symlink, ("path",)),
    "file.same": (_same_file, ("path", "other")),
    "file.executable": (_executable, ("path",)),
    "answer": (_answer, ()),
    "answer.matches": (_answer_matches, ("pattern",)),
    "sql.query": (_sql_query, ("db", "sql")),
    "cmd": (_cmd, ("argv",)),
    "script": (_script, ("script",)),
    "live.script": (_live_script, ("script",)),
    "net.listening": (_net_listening, ("port",)),
    "net.http": (_net_http, ("url",)),
    "process.running": (_process_running, ("name",)),
    "not": (_not, ("check",)),
    "any": (_any, ("checks",)),
}
_LIVE = {"live.script", "net.listening", "net.http", "process.running"}


def _pattern(value: object) -> None:
    if not isinstance(value, str) or len(value) > MAX_PATTERN:
        raise CheckError(f"A pattern must be text of up to {MAX_PATTERN} characters.")
    try:
        re.compile(value)
    except re.error as exc:
        raise CheckError(f"Not a usable pattern: {value!r}: {exc}") from exc


def _validate_values(check: dict) -> None:
    kind = check["type"]
    if kind == "cmd" and not (
        isinstance(check["argv"], list)
        and check["argv"]
        and all(isinstance(word, str) and not _PATH_CONTROL.search(word) for word in check["argv"])
    ):
        raise CheckError("A cmd check needs 'argv', a list of words.")
    if kind in ("script", "live.script") and not (
        isinstance(check["script"], str) and len(check["script"]) <= MAX_CHECK_SCRIPT
    ):
        raise CheckError(f"A script check needs 'script', up to {MAX_CHECK_SCRIPT} characters.")
    if kind == "sql.query" and not (isinstance(check["sql"], str) and len(check["sql"]) <= 4000):
        raise CheckError("A sql.query check needs 'sql', up to 4000 characters.")
    if "timeout" in check and (
        not isinstance(check["timeout"], int) or not 1 <= check["timeout"] <= MAX_CHECK_SECONDS
    ):
        raise CheckError(f"A check's timeout must be 1 to {MAX_CHECK_SECONDS} seconds.")
    if kind == "answer.matches":
        _pattern(check["pattern"])
    if kind == "file.mode" and not (
        isinstance(check["mode"], str) and _MODE.fullmatch(check["mode"])
    ):
        raise CheckError(f"Not a usable mode: {check['mode']!r}")
    if kind == "process.running" and not (
        isinstance(check["name"], str) and _PROCESS.fullmatch(check["name"])
    ):
        raise CheckError(f"Not a usable process name: {check['name']!r}")
    if kind == "net.http" and not (isinstance(check["url"], str) and _URL.fullmatch(check["url"])):
        raise CheckError(f"Not a usable URL: {check['url']!r}")
    if kind == "net.listening" and not (
        isinstance(check["port"], int) and 0 < check["port"] < 65536
    ):
        raise CheckError(f"Not a usable port: {check['port']!r}")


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
    _validate_values(check)
    if check["type"] == "not":
        validate(check["check"])
    if check["type"] == "any":
        if not isinstance(check["checks"], list):
            raise CheckError("An any check needs a list of checks.")
        for item in check["checks"]:
            validate(item)


def _walk(check: dict):
    yield check
    if check["type"] == "not":
        yield from _walk(check["check"])
    if check["type"] == "any":
        for item in check["checks"]:
            yield from _walk(item)


def uses_live(check: dict) -> bool:
    """Whether this needs the level's own running lab, not just its files."""
    return any(item["type"] in _LIVE for item in _walk(check))


def needs_sandbox(check: dict) -> bool:
    """Whether evaluating this runs anything. Only an answer against a pattern doesn't."""
    return any(item["type"] not in ("answer.matches", "not", "any") for item in _walk(check))


def uses_answer(level_checks: tuple[dict, ...]) -> bool:
    """Whether a level is finished by saying something, with 'game answer'."""
    return any(
        item["type"] in ("answer", "answer.matches")
        or (item["type"] == "live.script" and item.get("answer"))
        for check in level_checks
        for item in _walk(check)
    )


def evaluate(run: Runner, check: dict) -> bool:
    return bool(_TYPES[check["type"]][0](run, check))
