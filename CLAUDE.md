# Athena

A terminal toolkit (Textual TUI + Typer CLI) for people learning CTFs and basic OSINT, growing into a general Linux power-user tool (`docs/plan.md`). It finds flags and clues in challenge files, suggests what to try next, and explains how it got there. Python 3.13+, managed with uv. Developed on Fedora with KDE on Wayland.

## Commands

```sh
uv sync --extra snip            # every part, plus screen snipping. Plain `uv sync` removes snipping
uv run athena                   # the TUI
uv run athena ctf analyze PATH  # any tool's CLI: athena <tool> --help
uv run pytest -q                # the quick run, about 1 to 2 minutes. Leaves out level proofs
uv run pytest -q --full         # everything, with every level played for real, about 3 minutes
uv run ruff check . && uv run ruff format --check .
uv run python scripts/trial.py  # how many of tests/challenges Athena solves, showing the way
```

Supported versions are 3.13 to 3.15. To test another version without touching `.venv`:

```sh
UV_PROJECT_ENVIRONMENT=/tmp/venv313 uv run --python 3.13 --extra snip pytest -q --full
```

## Layout

- `src/athena/` is the core, and `packages/<part>/src/athena/` is one installable part: `ctf`, `osint`, `screen`, `linux`, `games`, `systems` or `recon`. They share the `athena.tools`, `athena.domains` and `athena.parts` folders, so import paths don't show which is which. A part must never ship those folders' `__init__.py` files, and must declare what it imports.
- `.../tools/<name>/` holds one tool per folder, each defining `TOOL = Tool(...)` in `__init__.py` (see `core/tool.py`). They're found automatically by `core/registry.py`. `decode/` in the `ctf` part is the simplest example. A new part needs a folder in `packages/`, an extra in the root `pyproject.toml`, and an entry in `data/parts.json`.
- `src/athena/contract/` is the JSON output format, standard library only. `src/athena/safety/probe.py` runs the fixed list of read-only commands that system checks use. `.../domains/<name>/` holds knowledge for one area, like `system`: collect a snapshot, then judge it with pure functions.
- `packages/games/src/athena/tools/games/levels/<subject>/*.toml` holds game levels. Adding a level means adding a file, and `athena games verify FILE` proves it works.
- `src/athena/core/` holds what every part needs: findings, the sandbox, recipes, the terminal assistant's engine, settings. It must work with no parts installed (`tests/test_architecture.py`).
- `.../parts/<name>/__init__.py` says what one installable part owns and provides. Its data files sit beside it, like `lessons.json` and `recipes/`. `core/parts.py` finds them, and core only reaches a part's code through `parts.provider(kind)`.
- `packages/ctf/src/athena/domains/ctf/` holds flags, wordlists, ranking and what else the CTF tools share.
- `packages/recon/src/athena/domains/recon/` has one module per section (`hardware`, `connections`, `radio`, `public`), each with `collect`, a pure `judge` and `card` (see `section.py`). `sections.py` lists them. Parsers it shares with the overview, like `nmcli -t` and `ss`, are in `core/parsing.py`. Its fixtures, recorded and redacted from a real machine, are in `tests/recon/fixtures/` (`scripts/record_recon_fixtures.py`).
- `src/athena/tui/` holds the TUI shell and shared pages. `tui/analysis.py` is the page CTF, Steg and recipe-only sections use.
- `packages/ctf/src/athena/parts/ctf/recipes/<section>/*.sh` holds Athena's own recipes. Users' recipes go in `~/.config/athena/recipes/<section>/`, and a new folder there becomes a new section.
- `src/athena/data/` holds core's data: the parts catalogue, flag notes and the shell hooks. Learning links and the wordlist catalogue are in the `ctf` part.
- `tests/` mirrors `src/`. `tests/conftest.py` points every XDG folder, `HOME` and the runtime folder at temporary directories, so tests never touch your real config, history, recipes or shell files.

## Rules

These are tested (`tests/test_architecture.py`) or are promises in the README. Don't break them.

- **Tools never import each other.** `core/` and `tui/` never import from `athena.tools`, `athena.domains` or `athena.parts`. Anything two tools in a part need goes in its domain. Anything every part needs goes in `core/`.
- **Challenge files are never run.** Athena's Python checks only read them. Archives are read in memory, never extracted to disk, with size caps.
- **The CTF Python checks start no processes unless asked.** `analyze_path(..., sandboxed=True)` adds the sandboxed steps (git history, objdump, Python's dis). The CLI and TUI pass it when recipes are on. `tests/tools/ctf/test_analysis.py` checks the default.
- **Anything that runs a tool on a challenge file goes through `core/sandbox.py`** (bubblewrap: no network, no home folder, read-only system and file, time, memory and output limits). Without bubblewrap, recipes are only shown, never run. `core/recipes.py` also refuses recipes that would execute `{file}`.
- **The web tool only contacts hosts in the user's scope** (`tools/web/scope.py`). Every request and redirect step is checked. Only a person adds hosts to the scope: never add one automatically.
- **Network discovery only probes ranges a person added with `athena recon network scope add`.** A range must be private, at most a /22 for IPv4, and directly connected (`domains/recon/network.check_range`). Never add one automatically: suggest it as a command to copy. A scan runs only when a person asks for that one, and is asked first each time (`--yes` for one run): `athena recon network scan`, `athena recon map --scan`, or `s` on the Recon page. Never from `athena recon` alone, opening the page, or the background job. Every packet goes through `lan_scan.Pacer`'s rate and time limits, unicast and web requests only go to addresses in the range, and no root. Only `tools/recon/lan_scan.py` (and `public.py`) may open sockets in recon. Remembered devices are keyed by range only, never a Wi-Fi name or location.
- **Everything a level runs goes through the lab sandbox** (`sandbox.lab_arguments`): setup, boot, the learner's shell and checks. A level's files are never read or run on the host, and checks judge the resulting state, never what was typed. A lab differs from a recipe: its folder is writable, it has no time limit, and it leaves out `--new-session`, so an interactive lab must only ever get a private terminal (`tools/games/play.py`). It has process, memory and disk limits instead (`lab_scope`, `lab_limits`). Pass `--expand-environment=no` to any `systemd-run` around a sandbox. A game's prompt hook must start no processes, so `exit` still works after a fork bomb. Without bubblewrap, levels are only shown. Text from user levels is untrusted, and their output goes through `tools/games/escapes.py`.
- **Nothing runs a suggested command by itself.** Suggestions are copy-only unless a person presses Run (the TUI's button or `x`, or typing the number in `athena assist`). That goes through `cli_assist.run_suggestion`, only in the sandbox, with scripts written with `{file}` and never built from what the user typed. Anything needing network, root or the user's files stays copy-only. Pressing Play is a person starting a level, which runs its setup in the sandbox. Hints and solutions are never run or typed, and only `athena games verify` runs solutions. The terminal hook sends commands, never output, only while an assistant is running, through `$XDG_RUNTIME_DIR` only, with secrets redacted. The one exception is tips, if a person turns them on: the hook also writes a per-terminal file there, which is reduced to shapes and deleted when the terminal closes. Shapes are built from an allowlist, so arguments and what aliases do are never stored (`domains/shell/tips.py`). At exit the hook also writes alias and function names there, using builtins only. Only names of installed programs, and alias names already counted, are kept. A program's identity is checked by reading its file, never by running it (`tips.program_is`).
- **Text from challenges, files, the web and history is untrusted.** Pass it through `core.sanitize.sanitize` (and `strip_ansi` for tool output) before display. Use `markup=False` on Textual widgets and `Text(...)` with Rich, so square brackets aren't read as markup.
- **The UI must never freeze.** Slow work runs in a worker thread. CPU-heavy Python analysis runs in a separate process (`core/isolated.py`), since it holds the GIL. That process runs in the sandbox and sends back only checked JSON, never pickle, which would let a compromised worker out. Findings reach the table in batches (`FLUSH_SECONDS`).
- **Files a recipe saves (in `/work/out`) are copied out as plain data:** regular files only, mode 0644, size-capped, into `~/.local/share/athena/artifacts/`. Only images are opened, and only after checking their first bytes (`core/browser.open_image`).
- **Every finding explains itself.** A title alone isn't enough: say what it means and what to try, with commands. `tests/test_no_empty_findings.py` checks this. When Athena finds a flag, show how, such as each decoding layer or the RSA steps.
- **System checks only read, through `safety/probe.py`.** No shell, no root, no prompts, only commands on its list. Text read from the system never goes into a command unless it's validated. `tests/test_architecture.py` stops domains using `subprocess` or the network, and stops AI libraries anywhere.
- **Never claim what wasn't checked.** A system check that couldn't read something reports it as `skipped` or `failed`, and never as fine. Never keep a list of networks a person has been on. Other people's device and network names are never kept, with one opt-in exception: recon's Bluetooth memory (`athena recon radio remember on`, off by default, decision 80 in `docs/recon-plan.md`), which keeps devices in one 0600 file and never the place.
- **Recon only listens.** It never transmits on a radio or scans a network, and it keeps nothing about other people's devices or networks. The public lookup contacts only its fixed hosts, only when a person asks that time, and lives only in `tools/recon/public.py`. A found stick's image is read only in the sandbox with userspace tools, and never mounted. `domains/recon` reads the machine only through `safety/probe.py` and file reads (`tests/test_architecture.py`), and `bluetoothctl` stays off the probe list, since it can hang for minutes.
- **Athena refuses to run as root** (`core/root_guard.py`), apart from help, `explain` and `collect`. `collect` is the only thing made for root: fixed read-only commands, no hashes, no private keys, and it saves as the person who ran sudo. `--allow-root` overrides it, but reading files then needs bubblewrap. `tests/test_root_guard.py` checks every command, so a new one can't skip this.
- **Nothing of Athena's stays running, and nothing starts unless a person turned it on.** `athena background` is a one-shot systemd user timer about once an hour. It only reads and warns, and never blocks or changes anything. It keeps no network names, addresses or log text, and desktop notifications hold fixed text only, since anyone can see a screen.
- **Never overwrite a user's files.** Their recipes, wordlists, themes and history live outside the package, so updates can't touch them. Athena's manifest lists only what it downloaded.

## Style

- **Ruff:** line length 100. `uv run ruff format` before finishing.
- **Docstrings and comments:** explain why, in plain sentences.
- **User-facing text:** plain English for beginners. Short sentences, no jargon without an explanation, and no hype. Say what Athena did and what to do next. This applies to finding details, status lines, CLI help and the README.
- **Findings:** use `core.findings.Finding(path, kind, category, title, detail, commands)`. Kinds are `flag`, `clue`, `output`, `tip`, `summary` and `warning`. Categories are like `web`, `crypto`, `pwn`, `rev`, `forensics`, `stego` and `misc`, and they drive the overview guess and the learning links.
- **Big reports use `core/report_view.py`:** a report of contract findings and checks in sections (overview, system, recon) goes through it, and `tui/report_view.py` on a page, rather than a renderer of its own. A tool only names its sections and checks (`report_view.Words`). Its docstring shows how.
- **Keys:** the footer must keep `q Quit` visible at 100 columns (`tests/test_shell.py`). Extra keys can be `show=False`, if the status line or details mention them.

## Working on it

- **Picking this up:** read `docs/handoff/next-session.md` first, if it's there.
- **Tests:** a plain `pytest` leaves out the tests marked `slow`, which play levels for real, and says so. Run `--full` before you finish anything touching levels, the sandbox, the lab or `verify`. CI always runs `--full` and fails if a level proof skips. Tests run on up to 6 workers. Naming one test runs it in this process, and `-n0` forces that. A test that fills the machine on purpose (fork bombs, filling the disk) goes in `xdist_group("stress")`, so it runs alone. Commit on the test run's exit code, never by searching its output for "passed".

- **Trying a change on real files:** `uv run athena ctf analyze DIR -r --flag-prefix PREFIX`. Add `--no-recipes` to see only the Python checks.
- **Recipes:** these are bash with `# athena:` headers (see the `core/recipes.py` docstring). `{file}` is the challenge file, `{wordlist:kind}` a wordlist, and `{context}` guesses from the challenge. Check one with `uv run athena recipes run SECTION PATH`.
- **New learning links:** check they load first, and keep them free and reputable.
- **README:** update it when behaviour a user would notice changes, especially anything about safety or privacy.
