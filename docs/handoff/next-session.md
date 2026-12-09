# Next session

Start here. The full plan is `docs/plan.md`, and its progress list at the top is the short version.

## Where things stand

- All work is on `linux-poweruser`. Nothing is pushed, and `main` doesn't have this work.
- The owner runs Athena with `uv run athena` while developing. The old installed copy was removed.
- Run `uv sync --extra snip`. A plain `uv sync` removes screen snipping, and its tests then skip.
- The full test suite takes well over 8 minutes (see "make the test suite faster" below).

## First: finish the two agents' work

When this was written, two agents had been told to stop, and were still wrapping up with uncommitted files. Merge only what they've committed, once they've reported. Don't merge a branch while its agent is still running.

| Agent | Branch | Work | Its note |
|---|---|---|---|
| Games | `worktree-agent-a91012107f5b8562a` | Review of every game subject, more levels, Docker and Kubernetes | `docs/handoff/games.md`, on its branch |
| Systems | `worktree-agent-a5a8d5687d520ae7e` | New `packages/systems/` part teaching Rust, with visuals | `docs/handoff/systems.md`, on its branch |

Four more worktrees (`a3a0960a...`, `ad45ba71...`, `addb4b75...`, `ade89bc0...`) are helpers the games agent started for writing levels. Their commits were already in the games branch when checked, so merge only the two above, then confirm with `git rev-list --count worktree-agent-a91012107f5b8562a..BRANCH` before deleting them.

Downloads for Docker and Kubernetes were approved by the owner. If an agent's result isn't in this conversation, read its branch and note rather than assuming what it finished.

**Then, in this order:**
1. Merge the games branch into `linux-poweruser`, then the systems branch.
2. Likely conflicts: `uv.lock` (regenerate with `uv lock`), `tests/cli_tree.json` (regenerate with `UPDATE_CLI_TREE=1 uv run pytest tests/test_cli_compat.py`), `README.md`, `src/athena/data/flag_notes.json`.
3. Check `flag_notes.json` for duplicate programs. A test fails on them, because a later JSON entry silently replaces an earlier one.
4. Check that level IDs in `packages/games/src/athena/parts/games/practice.json` still exist, as a level may have been renamed. `tests/core/test_practice.py` checks this.
5. Check the two parts work together: `uv run athena parts`, and that core still starts with both blocked (`test_core_works_with_no_parts_installed` needs new tools added to its blocked list).
6. Apply any `CLAUDE.md` wording the agents proposed, after reading it. They were told not to edit that file.
7. Run the full suite, `scripts/trial.py` and ruff. Add Docker, Kubernetes and Rust to the README's "What it does" section only if they really landed.
8. Confirm nothing was left running: `systemctl --user list-units --all | grep -i athena` (an `athena-spike-k8s-*.scope` was seen earlier, and was gone when last checked) and `pgrep -af 'kube|etcd|kwok|podman'`. Remove all six worktrees and their branches once merged.

Ask the owner before pushing or merging to `main`. CI has never run, so expect fixes, especially bubblewrap on Ubuntu runners.

## Then: higher priority, chosen by the owner

Phases 8, 5b and 10, in this order.

### 1. Phase 8: general command help (about half done)

This is the gap the owner would notice most: the assistant still treats every command as a CTF.

- Add general handlers through the `assist` provider in the Linux part: a failed `systemctl start`, permission errors, exit 126 and 127, and common `ssh`, `tar` and `git` failures.
- Let each part's ideas be turned off, so ordinary `curl` and `git clone` stop getting CTF advice.
- Add per-distro install hints. All 20 today use `dnf`, in `packages/ctf/src/athena/domains/ctf/assist.py`.
- Grow the hand-checked man page table in `tests/domains/test_commands.py` from 10 to 60+. A wrong meaning fails, and no meaning passes. Man page meanings stay out of the assistant's one-line notes until this passes.
- Smaller: a man page cache, `e1` to show all flags, notes in `recipes show`.

Done already: `athena cmd explain` and `check`, the strict parser, 70 programs and 195 flags of notes, and the split between the engine and CTF handlers.

### 2. Phase 5b: grouped sidebar

Small and visible. The sidebar is a flat list that has grown long. `q Quit` must stay visible at 100 columns (`tests/test_shell.py`).

### 3. Phase 10: tips (mostly built, never used for real)

Build in this order:
1. **The program check.** `grep` on the owner's shell is really `ugrep`, so a tip can be wrong for them. Refuse a tip if the name is an alias or function, or the binary isn't what the tip describes.
2. Check that an alias isn't replaced by a function before suggesting it.
3. Then **the owner uses it for a week**, as the plan requires. Its limits are starting guesses.
4. Only then: tested rewrites like `cp x{,.bak}`, with both forms run in real shells, and flag clusters.

Also missing: per-program skill, `tips level`, `tips wrong`, `tips pause`, `--alternatives`. With tips on, bash starts a process at every prompt (about 900 µs against a 100 µs budget). Closing a real Konsole window hasn't been tried, only hangups in a test terminal.

### 4. Phase 5b: the rest

Permanent rule IDs for the most useful CTF findings first. There are about 140 places that create them, and they all use provisional IDs for now. Then rank by rule ID, not title text (about 30 places match on titles, and rewording a title can change how it ranks). Skip `Domain` and `Tool.domain` unless a real need appears, since parts' `provides` covers most of it.

## Also to do: make the test suite faster

The owner asked for this. The full suite has grown from about 4 minutes to well over 8, and it makes agents and people look stuck while it runs. It was about 7 to 8 minutes before the games and systems work was merged, and that work adds more.

**Why it's slow:** most of the time is real work, because every game and Rust level is played for real to prove it. Per their notes, `kv-server` takes about 100 s and `lock-order` about 35 s, because their wrong answers wait for real timeouts. A Kubernetes level takes about 50 s, though those only run with `ATHENA_GAMES_DOWNLOADS` set.

**Start by measuring:** `uv run pytest -q --durations=30`, then decide. Ideas to try:

- A quick default for everyday work, with the full proof of every level on demand and in CI. Tests shouldn't silently skip in CI.
- Running tests in parallel with `pytest-xdist`, with a limit so a laptop stays usable. Check first that sandbox, terminal and timing tests can share a machine.
- Shorter waits for levels whose wrong answers wait on real timeouts, without making them flaky under load.
- Sharing Rust build output between level proofs, if that can't let one proof affect another.
- Only re-proving levels whose files, or the engine, have changed.

**Don't lose what the suite proves.** Every level must still be played for real somewhere before a release. A faster suite that stops proving levels is worse than a slow one.

## Other phases, lower priority

Status was checked against the code when this was written. Sizes are rough.

| Phase | Status | What's left |
|---|---|---|
| **0: Baseline** | Nearly done | Decision records were never written, since `docs/plan.md` section 6 does that job. The CI workflow has never run |
| **1: Flag notes** | Done | Nothing |
| **2: `athena system boot`** | Done | Nothing |
| **3: Speed and containment** | Nearly done | `screen`'s image decoding still runs outside the sandbox |
| **3b: Refuse root** | Done | Tested with faked root only |
| **4: JSON output** | Mostly done | `--format ndjson`, `--fail-on`, `athena catalog` |
| **6: System checks** | Partly done | CPU, memory and disk pressure and failed services exist. Not built: thermal, CPU throttling, swap thrashing, SMART disk health, coredumps, crash loops. TUI pages for `packages`, `tips`, `cmd` and `background` |
| **6b: Overview** | Mostly done | Not built: `autoconnect` on saved open networks, a changed gateway, private DNS on open networks. `ingest` as the fallback to `collect` |
| **6c: `athena ask`** | Mostly done | The test lists have 79 and 25 questions, against a plan of 200+ and 100+, and were written by the same author as the catalogue. Add real questions from use |
| **7: Packages** | Partly done | Only `dnf`. Not built: `apt`, `pacman`, Flatpak, old kernel removal. Only worth doing if the owner will use other distros |
| **9: Login start** | Built | `athena background` has never run on a real timer. `scripts/idle_audit.py` wasn't written. Not yet checked: behaviour at logout, and after a Python upgrade |
| **11: Learning** | Mostly done | `doctor` and `debug-bundle` exist, and `overview improve` covers most of `athena suggest`. More lessons: there are 9 for Linux |
| **12: Release** | Partly done | Text is repositioned, but the README quick start still leads with CTF. Debian/Ubuntu and Arch checks in CI. Merge to `main`, when the owner says so |
| **M3: Parts** | Done, with gaps | Sort tests by part so each is proven alone in CI, and split flag notes by part |
| **G1 to G3: Games** | Built | The agent's review may change this: read `docs/handoff/games.md`. No person has played the levels |
| **G4, G5: Docker, Kubernetes** | With the games agent | Read its note for how far the trials got |
| **Systems: Rust** | With the systems agent | Read `docs/handoff/systems.md`. C and C++ come later |
| **13: Optional** | Not started | Each needs its own decision: a plugin system, `athena fix`, and the Rust always-running watcher, which the owner skipped for now |

## Only the owner can do

- Play the game levels. No person has, and that's what G1's definition of done asks for.
- Run `sudo "$(uv run which athena)" collect`. It has only been tested with faked root.
- Turn on `athena background` and `athena tips` for a real week. `background` has never run on a real timer.

## Decided, so don't reopen

- No AI in Athena. `athena ask` matches a written catalogue.
- Stay on Python. The owner skipped Rust after seeing measurements. An always-running watcher for instant warnings is the one likely reason to revisit it.
- Typer stays below 0.29, since 0.29 loads Pydantic on every run (about 100 ms).
- Athena only warns and suggests. It never blocks anything or applies fixes.
- Password-protected Wi-Fi gets no warning. Only open or badly encrypted networks do.
- Login start and tips stay off until a person turns them on.
- Docker and Kubernetes downloads are approved: pinned, after asking, and only run in the sandbox. Never touch the owner's real Docker.

## Habits that prevented real mistakes

- **Don't use `Padoru.png` or other huge files.** The owner asked for this. Use small generated images.
- **Commit only if checks pass,** with `if ...; then git commit`. Twice a failed edit script was followed by a commit anyway.
- **Ruff reformats files between steps,** so scripted string replacements written against old text can stop partway. Check the script finished.
- **Try real tools, not only fixtures.** The real `ssh` manual gave "crease the verbosity" for `-v`, planted secrets found two bundle leaks, and `dnf advisory --available` gave a false alarm about an installed kernel.
- **Check a benchmark runs what it claims.** `python -m athena.cli` only imports the module, which produced a wrong 120 ms figure. The Phase 3 commit message's "about three times faster" still repeats it.
- **`.gitignore` has a stock `parts/` line,** negated for Athena's folders. A new location for parts needs its own exception, or it won't be committed or built into wheels.
