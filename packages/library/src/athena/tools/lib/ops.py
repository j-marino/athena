"""What each `athena lib` command does. Stdlib only, so the fast launcher can use it."""

import dataclasses
import os
import re
from collections.abc import Sequence
from functools import partial
from pathlib import Path

from athena.contract import argv
from athena.core import board, git_sync, redact, ssh_sign
from athena.domains.library import format as fmt
from athena.domains.library import state, store, trust
from athena.safety import probe

SIMILAR = 0.6
MAX_HANDOFF, MAX_POINT = 2500, 300  # Bytes in all, and characters in each point.
_HEAD = re.compile(r"(?m)^(?:On (\S{1,200}) at|At) ([0-9a-f]{40})\b")
PREFLIGHT_LIMIT = 5
QUERY_LIMIT = 10
SYNCED = ("entries", "events", ".gitattributes")
GIT_IDENTITY = argv("-c user.name=athena -c user.email=athena@localhost -c commit.gpgsign=false")


class LibError(ValueError):
    """Why a command couldn't be done, in words for a person."""


def _start(repo: str | None) -> Path:
    start = Path(repo).expanduser() if repo else Path.cwd()
    if not start.is_dir():
        raise LibError(f"{start} isn't a folder.")
    return start


def _view(start: Path, libraries: list[store.Library] | None = None) -> state.View:
    if libraries is None:
        libraries = state.visible(start)[0]
    return state.View(libraries, start, ssh_sign.verify_trust)


def _in_scope(item: state.Item, scope: str | None) -> bool:
    return scope is None or item.library.scope == scope


def _find(view: state.View, entry_id: str) -> state.Item:
    if not fmt.ID_PATTERN.fullmatch(entry_id):
        raise LibError("An id looks like A-0123456789ab.")
    item = view.find(entry_id)
    if not item:
        raise LibError(
            f"There's no usable entry {entry_id} here. `athena lib status` lists "
            "rejected files and untrusted projects."
        )
    return item


def _refuse_leaks(*texts: str) -> None:
    found = redact.contains_personal_leak("\n".join(texts))
    if found:
        raise LibError(
            f"A project library gets shared, and this holds private detail "
            f"({', '.join(found)}). Take it out, or record it with --scope personal."
        )


def preflight(task: str = "", repo: str | None = None, scope=None, limit: int = PREFLIGHT_LIMIT):
    """What to know before starting a task."""
    view = _view(_start(repo))
    if fmt.tokens(task):
        found = [item for score, item in view.search(task) if score > 0]
        found = [item for item in found if item.for_preflight]
    else:
        host = state.host_words()
        found = [
            item
            for item in view.items()
            if item.for_preflight
            and item.trusted
            and item.entry.kind == "attempt"
            and item.entry.outcome == "dead_end"
            and (not item.entry.applies_to or host & {w.lower() for w in item.entry.applies_to})
        ]
    found = [item for item in found if _in_scope(item, scope)][: max(limit, 0)]
    # Checked entries first, then those agents agreed on, so cutting to size drops the rest.
    return sorted(found, key=lambda item: (not item.trusted, not item.corroborated))


def query(terms: str, repo: str | None = None, scope=None, limit: int = QUERY_LIMIT):
    if not fmt.tokens(terms):
        return []
    view = _view(_start(repo))
    return [
        item
        for score, item in view.search(terms)
        if score > 0 and item.active and _in_scope(item, scope)
    ][: max(limit, 0)]


def show(entry_id: str, repo: str | None = None):
    view = _view(_start(repo))
    return _find(view, entry_id), view.links(entry_id)


def _target(start: Path, scope: str, external: bool, named: bool) -> store.Library:
    if scope == "personal":
        if external:
            raise LibError("--external is for a project library.")
        return store.personal()
    repo = store.find_repo(start) or (Path(os.path.realpath(start)) if named else None)
    if not repo:
        raise LibError("This isn't inside a repository. Give the project with --repo.")
    inside = store.in_repo(repo)
    outside = store.external(repo, trust.root_commit(repo))
    if external or (outside.root.is_dir() and not inside.root.is_dir()):
        return outside
    store.check_root(inside)
    if inside.root.is_dir() and not trust.repo_trusted(repo):
        raise LibError(
            "This project came with a library you haven't trusted. Look through "
            ".athena/library, then run: athena lib trust"
        )
    return inside


def _body(sections: dict[str, str], commands: Sequence[str], extra: str) -> str:
    parts = [f"## {name}\n\n{text.strip()}\n" for name, text in sections.items() if text.strip()]
    if commands:
        listed = "\n".join(commands)
        parts.append(f"## Commands\n\n```sh\n{listed}\n```\n")
    if extra.strip():
        parts.append(extra.strip() + "\n")
    return "\n" + "\n".join(parts)


def record(
    kind: str,
    title: str,
    *,
    summary: str = "",
    avoid: str = "",
    alternative: str = "",
    commands: Sequence[str] = (),
    body: str = "",
    tags: Sequence[str] = (),
    applies_to: Sequence[str] = (),
    anchors: Sequence[str] = (),
    related: Sequence[str] = (),
    supersedes: str | None = None,
    outcome: str = "",
    probe_argv: Sequence[str] = (),
    scope: str = "personal",
    external: bool = False,
    force: bool = False,
    created_by: str = "",
    repo: str | None = None,
) -> dict:
    if kind not in fmt.KINDS:
        raise LibError(f"The kind must be one of {', '.join(fmt.KINDS)}.")
    title = " ".join(title.split())
    if not title or len(title) > 200:
        raise LibError("Give a title of 1 to 200 characters.")
    outcome = outcome.replace("-", "_")
    if outcome not in fmt.OUTCOMES:
        raise LibError("--outcome is dead_end or worked.")
    if scope not in ("personal", "project"):
        raise LibError("--scope is personal or project.")
    if any(os.path.isabs(a) or ".." in Path(a).parts for a in anchors):
        raise LibError("An --anchor is a path inside the project, like src/app.py.")
    start = _start(repo)
    target = _target(start, scope, external, bool(repo))
    by = " ".join((created_by or os.environ.get("ATHENA_AGENT") or "local").split())[:200]
    tags = [*tags, *_context_tags(start, target, tags)]
    entry = fmt.Entry(
        fmt.new_id(kind),
        kind,
        target.scope,
        title,
        tuple(tags),
        tuple(applies_to),
        tuple(anchors),
        (supersedes,) if supersedes else (),
        tuple(related),
        outcome,
        tuple(probe_argv),
        fmt.timestamp(),
        by,
        _body(
            {"Summary": summary, "Avoid": avoid, "Alternative": alternative}, list(commands), body
        ),
    )
    data = fmt.render(entry)
    if len(data) > store.MAX_ENTRY_BYTES:
        raise LibError("The entry is over 64 KiB.")
    try:
        fmt.parse(data)
    except fmt.BadEntry as exc:
        raise LibError(f"That can't be saved: {exc}.") from exc
    if target.scope == "project":
        _refuse_leaks(data.decode())

    view = _view(start)
    replaced = _find(view, supersedes) if supersedes else None
    if not force and not supersedes and target.root.is_dir():
        same = view.near_duplicate(entry, target, SIMILAR)
        if same:
            # Another agent found the same thing: that's agreement, so it confirms the first.
            agreed = bool(by) and by != same.entry.created_by and entry.kind == same.entry.kind
            if agreed:
                _add_event(same, "confirm", by=by, reason="recorded the same independently")
            return {
                "id": same.entry.id,
                "scope": same.library.scope,
                "external": same.library.external,
                "file": str(same.library.root / same.relpath),
                "related_suggestions": [],
                "supersede_waits_for_verify": False,
                "merged": True,
                "confirmed": agreed,
            }
    neighbours = view.search(f"{entry.title} {' '.join(entry.tags)}", want=8)
    suggestions = [item.entry.id for score, item in neighbours if score > 0 and item.active][:3]

    new_in_project = target.scope == "project" and not target.external and not target.root.is_dir()
    store.init(target)
    store.create(target, store.entry_path(entry), data)
    # A project library you start here is your own, so it isn't hidden from you.
    if new_in_project:
        trust.trust_repo(target.repo)
    waiting = False
    if replaced:
        # Replacing a checked entry waits until a person has checked the new one.
        if replaced.trusted:
            waiting = True
        else:
            _add_event(replaced, "supersede", replacement=entry.id)
    return {
        "id": entry.id,
        "scope": target.scope,
        "external": target.external,
        "file": str(target.root / store.entry_path(entry)),
        "related_suggestions": suggestions,
        "supersede_waits_for_verify": waiting,
        "merged": False,
        "confirmed": False,
    }


def _context_tags(start: Path, target: store.Library, given: Sequence[str]) -> list[str]:
    """For a personal note made inside a repository, that repository's name, so notes made in
    another repository count for less here."""
    if target.scope == "personal" and (repo := store.find_repo(start)):
        tag = f"repo:{store.repo_label(repo)}"
        if tag not in given:
            return [tag]
    return []


def confirm(
    entry_ids: Sequence[str], by: str = "", reason: str = "", repo: str | None = None
) -> dict:
    """An agent says these entries held up when it relied on them. Two others, and an entry is
    corroborated: ranked higher and kept past its 21 days. Its commands stay withheld until a
    person verifies it, since agents' word is not a person's."""
    by = " ".join((by or board.caller()).split())[:40]
    view = _view(_start(repo))
    done, skipped = [], []
    for entry_id in dict.fromkeys(entry_ids):
        item = _find(view, entry_id)
        if by in ("", board.PERSON):
            skipped.append({"id": entry_id, "why": "name the agent confirming it with --by"})
            continue
        if by == item.entry.created_by:
            skipped.append({"id": entry_id, "why": "an entry's author can't confirm it"})
            continue
        if item.library.scope == "project":
            _refuse_leaks(reason)
        _add_event(item, "confirm", by=by, reason=" ".join(reason.split())[:300])
        done.append(entry_id)
    return {"confirmed": done, "skipped": skipped, "by": by}


def _git_state(repo: Path) -> dict:
    """Which commit a project is at, and how many files are changed. Empty if Git can't say.

    Comparing files makes Git run any filter the repository's own config names, so they're not
    counted in one that names any: it may have come from a stranger.
    """

    said = partial(git_sync.said, repo)
    head = said("rev-parse", "HEAD")
    branch = said("branch", "--show-current")
    named = said("config", "--show-scope", "--includes", "--get-regexp", r"^filter\.") or ""
    own = [row for row in named.splitlines() if not row.startswith(("global", "system"))]
    changed = None if own else said("status", "--porcelain", "--ignore-submodules=all")
    if head is None:
        return {}
    count = None if changed is None else len(changed.splitlines())
    return {"head": head, "branch": branch or "", "changed": count}


def _commits_since(repo: Path, head: str) -> int | None:
    count = git_sync.said(repo, "rev-list", "--count", f"{head}..HEAD")
    return int(count) if count and count.isdecimal() else None


def _handoffs(start: Path) -> list[state.Item]:
    """The handoffs in force here, newest first: this project's, or outside one, your own."""
    view = _view(start)
    scope = "project" if store.find_repo(start) else "personal"
    found = [item for item in view.items("handoff") if item.active and item.library.scope == scope]
    return sorted(found, key=lambda item: item.entry.created_at, reverse=True)


def handoff(
    title: str = "",
    *,
    did: Sequence[str] = (),
    then: Sequence[str] = (),
    watch: Sequence[str] = (),
    read: Sequence[str] = (),
    created_by: str = "",
    repo: str | None = None,
) -> dict:
    """Leave the next session what it needs, or with no title, read what the last one left.

    There's one in force for each project: a new one replaces the last, so nobody reads a pile.
    """
    points = {"Next": then, "Watch out": watch, "Read first": read, "Done": did}
    start = _start(repo)
    if not title.strip():
        if any(points.values()):
            raise LibError("Give the handoff a title: what was being done.")
        return _read_handoff(start)
    if not then:
        raise LibError("Say what comes next, with --next. Nothing left? Then it isn't a handoff.")
    for point in (point for items in points.values() for point in items):
        if len(point) > MAX_POINT:
            raise LibError(
                f"Keep each point under {MAX_POINT} characters. Save the detail with "
                "athena lib record, and name its id with --read."
            )
    project = store.find_repo(start)
    found = _git_state(project) if project else {}
    lines = [
        f"## {name}\n\n" + "".join(f"- {' '.join(item.split())}\n" for item in items)
        for name, items in points.items()
        if items
    ]
    if found:
        where = f"On {found['branch']} at" if found["branch"] else "At"
        lines.append(f"## State\n\n{where} {found['head']}\n")
    body = "\n".join(lines)
    if len(body.encode()) > MAX_HANDOFF:
        raise LibError(
            f"A handoff is at most {MAX_HANDOFF} bytes, so the next session reads little. Save "
            "the detail with athena lib record, and name its id with --read."
        )
    before = _handoffs(start)
    # A repository with no library of its own isn't given one just for this.
    made = record(
        "handoff",
        title,
        body=body,
        scope="project" if project else "personal",
        external=bool(project) and not store.in_repo(project).root.is_dir(),
        force=True,
        created_by=created_by or board.caller(),
        repo=repo,
    )
    for item in before:
        _add_event(item, "supersede", replacement=made["id"])
    return made | {"replaced": [item.entry.id for item in before]}


def _read_handoff(start: Path) -> dict:
    found = _handoffs(start)
    if not found:
        return {"item": None}
    item, project = found[0], store.find_repo(start)
    data: dict = {"item": item, "since": {}}
    if project and (now := _git_state(project)):
        was = _HEAD.search(item.entry.section("State"))
        data["since"] = {"changed": now["changed"], "branch": now["branch"]}
        if was:
            data["since"]["commits"] = _commits_since(project, was[2])
            data["since"]["same_branch"] = (was[1] or "") == now["branch"]
    return data


def _add_event(item: state.Item, kind: str, key: str | None = None, **extra: str) -> None:
    event = trust.new_event(kind, item.entry.id, **extra)
    if key:
        signed = ssh_sign.sign(*trust.signed_as(event), key)
        if not signed:
            raise LibError(f"Couldn't sign: {signed.reason}")
        event["sig"] = signed.signature
    trust.mark_made_here(event)
    store.append_event(item.library, event)


def _run_probe(argv: tuple[str, ...]) -> dict | None:
    if not argv:
        return None
    if argv not in probe.ALLOWED:
        return {"ran": False, "reason": "not on Athena's read-only list"}
    result = probe.run(argv)
    return {"ran": not result.failure, "reason": result.failure, "exit_code": result.exit_code}


def verify(
    entry_id: str, repo: str | None = None, sign: str | None = None, sha: str | None = None
) -> dict:
    """A person says this entry is right, as it reads now, or as it read when `sha` was shown."""
    view = _view(_start(repo))
    item = _find(view, entry_id)
    if sha is not None and item.sha != sha:
        raise LibError("This entry changed after it was shown. Read it again first.")
    probed = _run_probe(item.entry.probe_argv)
    if sign:
        signed = ssh_sign.sign(item.entry.id, item.sha, sign)
        if not signed:
            raise LibError(f"Couldn't sign: {signed.reason}")
        record_ = {
            "schema": "athena.trust/1",
            "id": item.entry.id,
            "sha256": item.sha,
            "sig": signed.signature,
            "at": fmt.timestamp(),
        }
        store.append_event(item.library, record_, trust_signature=True)
    trust.trust_here(item.entry.id, item.sha)
    replaced = []
    for old in item.entry.supersedes:
        found = view.find(old)
        if found and old != item.entry.id:
            _add_event(found, "supersede", sign, replacement=item.entry.id)
            replaced.append(old)
    return {
        "item": dataclasses.replace(item, trusted=True, expired=False),
        "probe": probed,
        "superseded": replaced,
        "signed": bool(sign),
    }


def demote(entry_id: str, reason: str = "", repo: str | None = None, sign: str | None = None):
    """Say an entry didn't hold up. Twice, and preflight stops showing it."""
    view = _view(_start(repo))
    item = _find(view, entry_id)
    reason = " ".join(reason.split())[:500]
    if item.library.scope == "project":
        _refuse_leaks(reason)
    _add_event(item, "demote", sign, reason=reason)
    return {"id": entry_id, "demotes": item.demotes + 1}


def trust_project(path: str | None = None) -> dict:
    repo = store.find_repo(_start(path))
    if not repo:
        raise LibError("There's no repository or project library there.")
    inside = store.in_repo(repo)
    store.check_root(inside)
    if not inside.root.is_dir():
        raise LibError(f"{repo} has no .athena/library to trust.")
    trust.trust_repo(repo)
    entries = sum(1 for _ in store.entry_files(inside))
    return {"project": str(repo), "entries": entries}


def browse(repo: str | None = None) -> tuple[list[state.Item], str, list[dict]]:
    """Every usable entry, newest first, the project whose library is hidden, if one is, and the
    files that couldn't be read."""
    start = _start(repo)
    libraries, hidden = state.visible(start)
    view = _view(start, libraries)
    try:
        items = sorted(view.items(), key=lambda item: item.entry.created_at, reverse=True)
        rejected = view.rejected()
    finally:
        view.close()
    return items, str(hidden) if hidden else "", rejected


def gc(purge: bool = False, scope=None, repo: str | None = None) -> dict:
    """Archive unchecked entries that ran out of time, and with purge delete archived files."""
    view = _view(_start(repo))
    archived, deleted = [], []
    signed = view.signatures
    for item in view.items():
        if not _in_scope(item, scope):
            continue
        gone = item.archived
        # A signature this machine can't check may be from another of yours, so leave those.
        if item.expired and not gone and not signed.get((item.entry.id, item.sha)):
            _add_event(item, "archive")
            archived.append(item.entry.id)
            gone = True
        if purge and gone:
            (item.library.root / item.relpath).unlink(missing_ok=True)
            deleted.append(item.entry.id)
    return {"archived": archived, "deleted": deleted}


def _git(root: Path, *args: str):
    return git_sync.run_git(root, [*GIT_IDENTITY, *args], allow_file_protocol=True, timeout=60)


def _must(root: Path, *args: str) -> str:
    done = _git(root, *args)
    if done.returncode != 0:
        raise LibError(f"git {args[0]} failed: {done.stderr.strip()[-300:]}")
    return done.stdout


def sync(remotes: Sequence[str] = ()) -> dict:
    """Commit the personal library, and exchange it with its remotes. Projects are never touched."""
    library = store.personal()
    store.init(library)
    root = library.root
    urls = []
    for url in remotes:
        url = git_sync.validate_remote_url(url)
        if "://" not in url and ":" not in url.split("/", 1)[0]:
            url = os.path.abspath(os.path.expanduser(url))
        urls.append(url)
    if not os.path.lexists(root / ".git"):
        _must(root, "init", "-q", "-b", "main")
    if (root / ".git").is_symlink() or not (root / ".git").is_dir():
        raise LibError("The personal library's .git isn't an ordinary folder.")

    def configured() -> dict[str, str]:
        listed = _git(root, "config", "--get-regexp", r"^remote\..*\.url$").stdout
        rows = (line.partition(" ") for line in listed.splitlines())
        return {key[len("remote.") : -len(".url")]: url for key, _space, url in rows}

    known = configured()
    for url in urls:
        if url not in known.values():
            number = 1
            while f"athena{number}" in known:
                number += 1
            _must(root, "remote", "add", f"athena{number}", url)
            known = configured()
    _must(root, "add", "--", *(name for name in SYNCED if os.path.lexists(root / name)))
    committed = _git(root, "diff", "--cached", "--quiet").returncode != 0
    if committed:
        _must(root, "commit", "-q", "--no-verify", "-m", "athena lib sync")

    results = []
    for name, url in sorted(known.items()):
        status = "synced"
        try:
            git_sync.validate_remote_url(url)
            fetched = _git(root, "fetch", "-q", name, "main")
            if fetched.returncode == 0:
                if _git(root, "rebase", "-q", f"{name}/main").returncode != 0:
                    _git(root, "rebase", "--abort")
                    raise LibError("its changes conflict with yours")
            elif "couldn't find remote ref" not in fetched.stderr:
                raise LibError(fetched.stderr.strip()[-300:])
            _must(root, "push", "-q", name, "HEAD:main")
        except (LibError, git_sync.UnsafeRemote) as exc:
            status = f"failed: {exc}"
        results.append({"remote": name, "status": status})
    return {"committed": committed, "remotes": results}


def status(repo: str | None = None) -> dict:
    start = _start(repo)
    libraries, hidden = state.visible(start)
    # Status is the one place that lists every folder in full, to catch a file edited by hand.
    view = state.View(libraries, start, ssh_sign.verify_trust, full=True)
    scopes: dict[str, dict] = {}
    for item in view.items():
        counts = scopes.setdefault(
            item.library.scope,
            {"entries": 0, "trusted": 0, "unverified": 0, "kinds": {}},
        )
        counts["entries"] += 1
        counts["trusted" if item.trusted else "unverified"] += 1
        if item.corroborated and not item.trusted:
            counts["corroborated"] = counts.get("corroborated", 0) + 1
        counts["kinds"][item.entry.kind] = counts["kinds"].get(item.entry.kind, 0) + 1
        for flag in item.flags:
            counts[flag] = counts.get(flag, 0) + 1
    return {
        "scopes": scopes,
        "rejected": view.rejected(),
        "hidden_project": str(hidden) if hidden else "",
    }
