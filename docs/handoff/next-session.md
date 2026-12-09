# Next session

Start here. The full plan is `docs/plan.md`, and its progress list at the top is the short version. Each piece of work from 2026-12-09 has its own note in `docs/handoff/`, listed below.

## Recon: first full version, on the `recon` branch

Built on 2026-12-09 from `docs/recon-plan.md`, phases R0 to R5. The owner asked for it on its own branch: `recon`, made from `linux-poweruser` at `2162164`. `uv run pytest -q --full` passed there with 3740 passed and 6 skipped at `cc910b3`, and `scripts/trial.py` solves 6 of 6. Not merged into `linux-poweruser` yet: ask the owner.

- **Notes:** `docs/handoff/recon-r0.md` to `recon-r5.md`, one per phase, each with what's left.
- **The owner will test it on their own network next.** `recon-r5.md` has the steps for the public lookup, including a `tcpdump` check. No real request to `stat.ripe.net` has been sent yet.
- **Not tried with real hardware:** every plug-in case is a synthetic sysfs tree. The found-stick guide's steps a to f, per-interface authorisation and `blockdev --setro` need a real stick.
- **Left:** R6 (the opt-in USB baseline and background warnings). Merging R2's `guide_checks.py` sysfs reader with R1's `hardware.devices()`. The Connections card's live `w` toggle. Whether a network without IPv6 makes the public check `skipped` instead of `failed`.
- **Fixed on this branch only:** `athena debug-bundle` no longer saves BlueZ's raw reply, which held nearby devices' names. `linux-poweruser` still has that leak until `recon` is merged.
- **Flaky under parallel load, each seen once:** `tests/test_assist_ui.py::test_the_run_button_runs_a_script_in_the_sandbox` and `tests/test_themes.py::test_holding_a_key_in_the_theme_list_previews_only_where_it_stops`. Both pass alone.

## Where things stand

- All work is on `linux-poweruser`. Nothing is pushed, and `main` doesn't have this work. Ask the owner before pushing or merging to `main`.
- Run `uv sync --extra snip`. A plain `uv sync` removes screen snipping, and its tests then skip.
- **The suite is clean:** `uv run pytest -q --full` gave `3465 passed, 6 skipped in 167.76s` at commit `52ca4f5`. `scripts/trial.py` solves 6 of 6, and ruff is clean. The 6 skips are the Docker and Kubernetes levels and `test_live_backends.py`, which need `athena games get` downloads, plus the `rg` identity test, because `rg` isn't installed.
- A plain `uv run pytest -q` is the quick run, about 70 to 80 s on 6 workers. It leaves out the level proofs and says so. Use `--full` before finishing anything that touches levels, the sandbox, the lab or `verify`.
- CI has never run. Expect a first round of fixes, especially bubblewrap and user namespaces on Ubuntu runners.

## What was done on 2026-12-09, and where its notes are

| Work | Note | Left over |
|---|---|---|
| 3 failing tests, Rust crashes, crash reports | `fixes.md` | Level proofs only test the cgroup path, not the `ulimit` fallback |
| Phase 8: general command help | `phase8.md` | Man meanings in the one-line notes, a TUI toggle per part, install hints for general tools |
| Grouped sidebar, rule ids (5b) | `sidebar.md` | About 115 sites still have provisional ids; recipe findings; `family()` |
| Tips program check and commands (10) | `tips.md` | The owner's week of real use; rewrites; `hash -p` |
| Test speed | `test-speed.md` | Shorter Rust timeouts are suggested there, untested |
| Games review: 117 to 139 levels | `games.md` | Docker and Kubernetes levels; `/etc/hostname` and `machine-id` in labs |
| CTF ideas off, challenge-folder tip | `ctf-hint.md` | `athena ctf open` turning CTF ideas on, a saved flag prefix |
| Clearer page titles | `names.md` | No splits were made, and the note says why |
| Readable overview, `--brief` | `overview-layout.md` | `packages` and `cmd` still have their own printers |
| Recon plan | `docs/recon-plan.md` | Decisions 51 to 63 |
| Agent harness plan | `docs/agent-harness-plan.md` | Decisions 64 to 79. 64 reverses plan decision 14 |

## Waiting on the owner's decisions

- **Recon:** decisions 51 to 63 in `docs/recon-plan.md` are decided. R0, the skeleton, is built on the `recon` branch: see `recon-r0.md`, which also splits R1 to R5 by file.
- **Agent harness:** decisions 65 to 79 in `docs/agent-harness-plan.md`. The owner decided it comes after recon is built, and that there's no MCP server for now (decision 64 is no, so decision 14 in `docs/plan.md` stands). Nothing is built.
- **Lab hostname:** the real `/etc/hostname` and `/etc/machine-id` are readable in every lab, because `/etc` is bound read-only (`games.md`). The fix belongs in `core/sandbox.py`. Check first that nothing a level uses needs the real machine id.
- **Phase 8:** whether man page meanings, which now pass the zero-wrong table, go into the one-line notes.
- **CTF:** whether `athena ctf open FOLDER` should turn CTF ideas on, and whether to keep a saved flag prefix for the folder tip.
- **Rule ids:** whether `family()` keys on rule ids, which would merge two different cookies into one step.
- **Page title:** "Analyze challenge", or "Auto CTF" as the owner first suggested.

## Worth fixing soon, whatever is decided

- **`core.sanitize` keeps invisible characters:** Unicode tag characters, zero-width characters and the byte order mark (`docs/agent-harness-plan.md`). They can hide text from a person.
- **Some finding titles hold outside text,** like the Wi-Fi name in the overview's title. The rules say untrusted text is sanitized, which it is, but it shouldn't be in a title.
- **The `bluetoothctl devices Connected` suggestion** in the overview: the recon plan found `bluetoothctl` hung for over 120 s with the Bluetooth service stopped. A suggestion that hangs is a poor one.

## Then, in the old order

The owner's earlier order was Phases 8, 5b and 10, and all three moved forward on 2026-12-09. Next by the old table:

| Phase | What's left |
|---|---|
| **0: Baseline** | Run CI for the first time |
| **3: Containment** | `screen`'s image decoding still runs outside the sandbox |
| **4: JSON** | `--format ndjson`, `--fail-on`, `athena catalog` |
| **6: System checks** | Thermal, throttling, swap thrashing, SMART, coredumps and crash loops (these must ignore executables under `/lab/` and `/toolchain/`), and TUI pages for `packages`, `tips`, `cmd`, `background` |
| **6b: Overview** | `autoconnect` on saved open networks, a changed gateway, private DNS on open networks, `ingest` |
| **6c: Ask** | Real questions from use |
| **7: Packages** | `apt`, `pacman`, Flatpak, old kernels, only if the owner wants other distros |
| **9: Login start** | Has never run on a real timer |
| **12: Release** | The README quick start still leads with CTF. Debian, Ubuntu and Arch in CI. Merging to `main` |
| **G4, G5** | More Docker and Kubernetes levels |
| **Systems** | The `play` key menu is untested. Moving shared code into core is suggested in `systems.md` |

## Only the owner can do

- Play the game levels. No person has.
- Run `sudo "$(uv run which athena)" collect`. It has only been tested with faked root.
- Turn on `athena background` and `athena tips` for a real week, after running `athena assist install` again for the new hook.
- Valkey listens on every address at port 6379, and the Wi-Fi zone `FedoraWorkstation` allows ports above 1024. Check it has a password or bind it to loopback.
- Clear the 42 failed `drkonqi-coredump-processor@` units left by the crash flood: `sudo systemctl reset-failed 'drkonqi-coredump-processor@*'`.

## Decided, so don't reopen

- **Next is recon** (`docs/recon-plan.md`), then the agent harness. No MCP server for now.
- `NOTE` items in the overview stay one line in the normal view.
- Practice games and Rust practice sit under one "Dev games" sidebar heading (`sidebar_groups` in `data/parts.json`).

- No AI in Athena. `athena ask` matches a written catalogue. (The harness plan's MCP server would make Athena a tool that AI calls, which is decision 64.)
- Stay on Python.
- Typer stays below 0.29, since 0.29 loads Pydantic on every run (about 100 ms).
- Athena only warns and suggests. It never blocks anything or applies fixes.
- Password-protected Wi-Fi gets no warning.
- Login start and tips stay off until a person turns them on.
- CTF assist ideas start off. A person turns them on.
- Docker and Kubernetes downloads are approved: pinned, after asking, and only run in the sandbox. Never touch the owner's real Docker.

## TUI speed, measured on 2026-12-09

Headless at 120x40, every page built, keys at 30 a second. Scripts to rerun this are described in the commit `495ae46` message.

- Moving through the sidebar by key works like the colour scheme list: the highlight moves at once, and the page is drawn once it has rested for `SETTLE_SECONDS` (0.1 s). A held key draws nothing until it's let go. Enter, and moves made by code (`Sidebar.show_page`), show the page at once. The owner tried it and finds it smooth.
- **Flaky test seen once:** `tests/systems/test_pane.py::test_a_check_runs_in_a_worker_and_shows_the_real_error` asserts "Checking" right after pressing `c`, and failed once in a parallel quick run. It passed 12 times alone and in two more full quick runs. It doesn't touch the sidebar.
- A theme change restyles only what's shown. Hidden pages are restyled when next shown (`AthenaApp.refresh_css`, `_stale_pages`). About 300 ms became 65 to 105 ms.
- **Still slow:** drawing a page costs 20 to 150 ms. Decode text, Machine overview and Rust practice are the slowest, and no single widget stands out. Textual re-reads every stylesheet on a theme change, which costs 25 to 60 ms. Not yet checked in a real terminal, where the owner noticed the stutter.

## Habits that prevented real mistakes

- **Worktrees made by the agent tool start from `main`,** not the branch you're on. Every agent on 2026-12-09 found this and reset to `linux-poweruser`. Tell agents to check their base first.
- **Agents' worktrees don't get fixes merged after they started.** Rust crashes kept appearing after the fix was merged, from worktrees that hadn't merged it. Ask running agents to merge the branch when something they test changes.
- **Commit on the test run's exit code** (`if uv run pytest ...; then git commit`), never by searching its output for "passed": "2 failed, 3153 passed" contains it.
- **Don't use `Padoru.png` or other huge files.** Use small generated images.
- **Ruff formats Python code blocks inside Markdown.** Mark a block that isn't real Python as `text`.
- **Try real tools, not only fixtures.** A real run found "42 of system services failed" and the `athena ask` breakage after the overview change.
- **`.gitignore` has a stock `parts/` line,** negated for Athena's folders. A new location for parts needs its own exception.
