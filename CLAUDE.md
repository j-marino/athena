# Athena — Agent & Developer Rules

Deterministic Linux admin, CTF/OSINT learning, and agent-memory toolkit (Python 3.13+, Typer CLI + Textual TUI, managed with `uv`). Architecture: `docs/architecture.md` · Execution plan (resume at Phase 1): `docs/roadmap.md` · Findings: `docs/findings.md` & `.athena/library/`.

## Commands

```sh
uv sync                         # core + all parts (add --extra snip on Wayland desktops)
uv run athena                   # Textual TUI
uv run athena overview          # any CLI tool: athena <tool> --help
uv run pytest -q                # quick suite (skips slow real-sandbox level proofs)
uv run pytest -q --full         # full suite including all level proofs
uv run ruff check . && uv run ruff format --check .
uv run python scripts/trial.py  # CTF challenge regression check
```

Commit only on the test command's exit code (`0`), never by grepping output for `"passed"`.

## Workspace Layout

- `src/athena/` holds core (`contract/`, `safety/probe.py`, `core/`, `tui/`). Core must run with zero parts installed (`tests/test_architecture.py`).
- `packages/<part>/src/athena/` holds installable parts (`ctf`, `osint`, `screen`, `linux`, `games`, `systems`, `recon`, plus planned `library` and `fleet`), sharing namespace folders `parts/`, `domains/`, and `tools/` (parts must never ship `__init__.py` in those three roots).
- Each tool folder `.../tools/<name>/` defines `TOOL = Tool(name="<name>", ...)` matching its folder name (`core/registry.py`). Note `.gitignore` ignores `parts/` and `lib/` globally; negate new Athena package paths explicitly.

## Non-Negotiable Rules (`tests/test_architecture.py`)

- **Strict import boundaries:** Tools never import each other. Domains never import other domains, `tools`, `tui`, `subprocess`, or network modules (`collect` snapshot -> pure `judge`). `core/`, `tui/`, `contract/`, and `safety/` never import `athena.tools`, `athena.domains`, or `athena.parts` (use `core.parts.providers(...)`). `contract/` uses Python stdlib only.
- **Zero AI inside & zero resident daemons:** No LLM/ML/vector-DB packages anywhere. Nothing stays running in the background; optional timers are one-shot `systemd --user` units. Respect `x86-64-v1` (no AVX/AVX2) and low-RAM constraints.
- **Zero context-window pollution:** Keep agent instructions, CLI outputs (`--format agent`), and repo Markdown concise and high-signal. Never bloat prompts with banners, unrequested `info` dumps, or dead documentation.
- **Containment & host safety:** Never execute challenge or untrusted files. External file tools and game labs run exclusively through `core/sandbox.py` (`bubblewrap`, `--expand-environment=no` on `systemd-run`). System/recon checks read the host solely through `safety/probe.py` allowlists and `/proc` or `/sys` reads. State-changing commands are always copy-only; nothing runs a suggested command without an explicit human Run action in the sandbox.
- **Scopes, root, & privacy:** Web requests (`tools/web/scope.py`), LAN scans (`athena recon network scope`), and fleet peers (`athena fleet`) only touch targets a human explicitly enrolled. `core/root_guard.py` refuses root except `--help`, `schema`, `explain`, and `collect`. Never claim unchecked items are fine (`skipped`/`failed`/`unsupported`). Never store Wi-Fi history or other people's device/network names (except opt-in `0600` Bluetooth memory).
- **Untrusted text & UI responsiveness:** Sanitize external text (`core.sanitize.sanitize`, `contract.agent.agent_clean`, `markup=False` in Textual, `Text(...)` in Rich). Every finding must explain what it means and what to try (`tests/test_no_empty_findings.py`). Keep slow work in workers/isolated JSON subprocesses (never `pickle`), reuse `core/report_view.py` + `tui/report_view.py`, and keep `q Quit` visible at 100 columns (`tests/test_shell.py`).
- **Style:** Ruff line length `100` (`uv run ruff format` before finishing). Plain, direct English without hype or unexplained jargon. Never overwrite user config, recipes, themes, or libraries.
