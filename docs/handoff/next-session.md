# Next session

Start here. The full plan is `docs/plan.md`, and its progress list at the top is the short version. Each piece of work from 2026-12-09 has its own note in `docs/handoff/`, listed below.

## Start here: recon, on the `recon` branch

**Work on `recon`, not `linux-poweruser`.** The owner asked for recon on its own branch, made from `linux-poweruser` at `2162164`. **Don't merge it into `linux-poweruser` or `main` until the owner says so.** At `5428b77`, `uv run pytest -q --full` gave 3936 passed and 6 skipped, `scripts/trial.py` solves 6 of 6, and ruff is clean.

Recon is its own part, like ctf, osint and games: `packages/recon/` (`athena-recon`), the `recon` extra, an entry in `data/parts.json`, and its own dependencies (`httpx`, `jeepney`). Architecture tests keep core from importing it, and only `tools/recon/public.py` and `lan_scan.py` may open sockets.

### First: real data still in git history (owner to decide)

A check on 2026-12-09 compared this machine's real identifiers with everything committed that day. Four kinds had been committed. They're replaced with placeholders on `recon` at `803ad5c`, so `recon`'s current files hold none of them, but:

- **`linux-poweruser`'s current files** still hold the owner's home Wi-Fi name, in `docs/agent-harness-plan.md`, around line 64 (the example `"title": "On Wi-Fi: ..."`). The same file names a second local account, around line 440. `803ad5c` has the wording to copy.
- **Older commits on both branches** still hold the values. Each entered at:
  - the Wi-Fi name and the account name: `92a6134`, on both branches
  - two real hardware addresses from the owner's network (router or neighbours), in `tests/recon/test_fixtures.py`: `215e3aa`, `recon` only
  - a local device address (`192.168.1.x`), in `docs/handoff/recon-network.md`: `b17a2ed`, `recon` only

**Nothing has been pushed,** so the history can still be rewritten. The plan that was offered and not yet approved:
1. Make backup branches of both.
2. Add one commit on `linux-poweruser` with the same change as `803ad5c`.
3. Rewrite both branches' local history to replace those values in every commit, for example with `git filter-repo --replace-text`.
4. Check with `git log --all -S'<value>'` that none remain.

Commit ids change from where each value first entered. **Ask the owner before doing any of it, and before any push.**

To check again: collect the machine's real identifiers into a file that isn't committed, then search `git diff 13a93d4 <branch>` and `git log --all -S` for each. The identifiers are:
- hardware addresses from `ip -j link` and `ip -j neigh`, and `/sys/class/bluetooth/hci0/address`
- USB serials
- Wi-Fi names from `nmcli`
- `/etc/machine-id`
- the owner's name
- global IPv6 addresses

Don't print the values. Report only which files and commits match. Fixtures keep private addresses like the router's `192.168.1.254` on purpose.

### What's built

| Command | What it does | Note |
|---|---|---|
| `athena recon` | Hardware, connections and radio, read from this machine, sending nothing | `recon-r0.md` |
| `recon usb` | Every USB device and its parts, odd-device rules (BadUSB), USBGuard, automount, Thunderbolt, IOMMU, mount state | `recon-r1.md`, `recon-bluetooth-usb.md` |
| `recon usb found`, `usb image FILE` | Guarded steps for a found stick, with no lecture (decision 57), and reading its image in the sandbox, never mounted | `recon-r2.md` |
| `recon connections [--watch]` | Sockets by program and owner (DB-IP data on disk), listeners on every address, VPN, DNS | `recon-r3.md` |
| `recon radio` | Nearby Wi-Fi from NetworkManager's list, saved-network count, address randomisation, Bluetooth state, and keeping Bluetooth off | `recon-r4.md` |
| `recon radio --bluetooth-scan` | A Bluetooth search when asked. It hears phones now, with kinds and signal. Opt-in `remember`, `devices`, `name` and `forget` (decision 80) | `recon-bluetooth-memory.md` |
| `recon public` | Public address and owner from `stat.ripe.net`, asked every time | `recon-r5.md` |
| `recon network scope / scan / devices / name / forget` | Discovery on a private range a person added: ping, mDNS, SSDP, UPnP, 16 ports, NetBIOS, rate-limited, remembered by range (decision 81) | `recon-network.md` |
| `recon map [--scan] [--json]` | One terminal tree: this machine, router and devices by kind, Bluetooth, the internet's organisations | `recon-map.md` |
| Recon page | Cards, findings, map (`m`), scan (`s`), Bluetooth search (`b`), public lookup (`p`), found-stick guide (`u`), names (`n`), selectable text and copy keys (`c`, `y`, `1`-`9`) | `recon-copy.md`, `recon-map.md` |

**The shared report layout,** `core/report_view.py` with `tui/report_view.py`, is used by recon, the overview, `athena system` and `athena packages`. New big reports should use it (`report-view.md` lists what to move next).

The owner's real data on this machine: the scope holds `192.168.1.0/24`, and `~/.local/share/athena/recon/network.json` holds three scans. Bluetooth memory is off. Don't commit or copy either into notes.

### What the owner plans next

1. **Deeper network recon.** Starting points from `recon-network.md` and `recon-map.md`:
   - The network memory keeps no ports or services, so the map shows them only after a new scan. Decide whether to keep them.
   - The classification word lists need tuning on real devices.
   - No LLMNR. IPv6 ranges only get an all-nodes ping and the neighbour table.
   - nmap isn't run, because the sandbox has no network variant. The findings offer nmap commands to copy. A network-allowed, scope-bound sandbox would be a decision for the owner.
2. **Recon on plugged-in phones and other USB devices.** Today `recon usb` lists a phone as USB parts: MTP or PTP, a network adapter for tethering, ADB. Starting points:
   - A real phone needs recording as a fixture. `scripts/record_recon_fixtures.py --usb-only` is how the plain stick was recorded, with its serial redacted.
   - Decide what's read-only and safe: sysfs and descriptors, and whether `adb devices` or `gio`/MTP listing goes through `safety/probe.py`.
   - Anything that reads files on a phone must stay sandboxed and copy-out-as-data, like the found-stick image.
   - The `recon.usb.adds_network` rule already flags a phone that tethers.

### Left, and known rough edges

- Not tried with real hardware: the found-stick steps a to f, per-interface authorisation and `blockdev --setro`.
- R6: an opt-in USB baseline and background warnings.
- R2's `guide_checks.py` sysfs reader should be merged with R1's `hardware.devices()`.
- Radio has no `--brief`.
- Some recon reasons still show probe codes like "(missing_program)".
- Whether a network without IPv6 makes the public check `skipped` rather than `failed`.
- No real request to `stat.ripe.net` has been sent: `recon-r5.md` has the owner's test steps.
- A drag selection on the page is lost if the Hardware card's 2-second re-read changes the findings mid-drag.
- **Fixed on this branch only:** `athena debug-bundle` no longer saves BlueZ's raw reply, which held nearby devices' names. `linux-poweruser` still has that leak until `recon` is merged.
- **Flaky under parallel load, each seen once:** `tests/test_assist_ui.py::test_the_run_button_runs_a_script_in_the_sandbox`, `tests/test_themes.py::test_holding_a_key_in_the_theme_list_previews_only_where_it_stops` and `tests/domains/test_tips.py::test_closing_the_window_tells_athena[bash]`. All pass alone. The three Recon page flakes were fixed at their cause (`recon-map.md`).

### Decisions made on 2026-12-09, in `docs/recon-plan.md`

- **51 to 63:** accepted as recommended, except 57: no "hand it in" advice and no repeated warnings for a found stick.
- **55 changed by 81:** active discovery on the owner's home network, only on ranges a person adds.
- **58 changed by 80:** opt-in Bluetooth memory.
- **64 to 79 belong to `docs/agent-harness-plan.md`.** The harness comes after recon, with no MCP server for now.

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
