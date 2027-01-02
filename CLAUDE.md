# Athena: rules for agents and developers

Rules-based Linux admin, recon, CTF and agent-memory toolkit. Python 3.13+, Typer CLI, Textual TUI, `uv`. Design: `docs/architecture.md`.

```sh
uv sync                         # core and all parts (--extra snip on Wayland desktops)
uv run athena                   # the TUI; any command: athena <tool> --help
uv run pytest -q                # behaviour, layout, lint and format
uv run python scripts/trial.py  # CTF regression check
```

Commit only when the tests exit with `0`. Don't judge by the word "passed".

## Work with Athena itself

- Start: `athena lib handoff`, then `athena lib preflight <task>`. Find other commands with `athena agent find <words>`.
- Take work with `athena agent task next`, and end it with `athena agent task done <ID> "what changed"`.
- Save what didn't work: `athena lib record attempt "..." --outcome dead_end --avoid "..." --scope project`.
- End: `athena lib handoff "what this was" --next "..." --watch "..."`. It replaces the last one.

## Layout

- `src/athena/`: core. It works with no part installed.
- `packages/<part>/src/athena/{parts,domains,tools}/`: a part. No `__init__.py` in those three folders. `.gitignore` ignores `parts/` and `lib/`, so add an exception for a new one.
- `tools/<name>/` holds `TOOL = Tool(name="<name>", ...)`. Domains are pure: `collect` takes a snapshot, and `judge` reads only that.
- Games live on the `games` branch.

## Rules the tests can't check

`tests/test_architecture.py` and Ruff enforce imports, no AI libraries, which files may start programs, no background processes, plain-text widgets and style. If one fails, fix the code, not the list. The rest is yours:

- Never run challenge or untrusted files. Their tools run only through `core/sandbox.py`, and system checks only through the lists in `safety/probe.py`. Suggested commands are for a person to copy or confirm. Fixes run only from the list in `safety/apply.py`, once a person agreed or allowed it.
- Contact only what a person enrolled: web scope, LAN scope, fleet.
- Never call something fine if it wasn't checked. Say `skipped`, `failed` or `unsupported`.
- Never store Wi-Fi history or other people's device or network names, except the opt-in Bluetooth memory.
- Never overwrite a person's config, recipes, themes or notes.
- It must run on old `x86-64-v1` machines with little memory.
- Write plain, direct English. Keep agent output and these notes short.
