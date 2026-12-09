# Next session

Start here. The full plan is `docs/plan.md`, and its progress list at the top is the short version.

## Where things stand

- All work is on `linux-poweruser`. Nothing is pushed, and `main` doesn't have this work.
- The owner runs Athena with `uv run athena` while developing. The old installed copy was removed.
- Run `uv sync --extra snip`. A plain `uv sync` removes screen snipping, and its tests then skip.
- The full test suite takes about 14.5 minutes and has 3 known failures (see below).

## First: fix the three failing tests

Both agents' branches are merged into `linux-poweruser`, and their worktrees and branches are removed. Lint passes, `uv lock` is fine, `scripts/trial.py` solves 6 of 6, and nothing was left running. The full suite is not clean: `3 failed, 2947 passed, 5 skipped in 864.87s`. The owner chose to leave these for now, so the merge went in with them failing.

**1. `tests/test_json_output.py::test_every_command_has_json_or_a_stated_reason_not_to`.** 14 `systems` commands, such as `systems clean` and `systems path`, have neither `--json` nor a reason in the test's `NO_JSON` table. Add one or the other for each. This is simple and understood.

**2 and 3. Two Rust level proofs**, in `tests/systems/test_levels.py::test_the_level_really_works`. Both fail every time under pytest:

- `rust/catch-the-bugs`: every solution's normal tests pass, then its `catches` check says "Your tests don't build against a version of the code with a bug put in". Cargo says `could not compile level (lib test)` and `(test "duration")`, each with 1 error. The compiler's own error wasn't seen, because the output captured stops at that summary.
- `rust/thread-pool`: wrong answer 1 should fail with "three workers should do all the jobs". Instead the tests crash after 4 pass, with "Your program stopped itself", which is an abort.

**The cause isn't known.** What was checked:

- Both pass when `verify.problems` is run directly, outside pytest, with the real `HOME` and scratch XDG folders.
- Setting a scratch `HOME` in that direct run only gives "It needs cargo". `tests/conftest.py` replaces `HOME` too, and `tests/systems/test_levels.py` finds the toolchain at collection, before that happens. So a throwaway test has to call `checking.can_build()` at import to reproduce this.
- Not checked: whether they also fail on the systems branch alone. Those commits are still in history (branch tip was `0a2b3b0`), so check out `0a2b3b0` in a temporary worktree and run the same test.

Suspects, neither proven: the test environment's `HOME` and temporary folders, and the games agent's changes to `core/sandbox.py` and `lab_limits`, which merged alongside the systems part. `session.py` calls `sandbox.lab_limits`, so a tighter process or memory limit could explain the abort. It wouldn't obviously explain a compile error.

Start by printing the full compiler output for `catch-the-bugs`. Don't weaken the proof to make these pass, as a level may really be broken.

**Then the leftovers from the merge:**

- `src/athena/manual.py` `FILES` needs `~/.local/share/athena/systems/` and `~/.cache/athena/systems`.
- `README.md`'s "What it does" section doesn't mention Docker, Kubernetes or Rust yet. Docker and Kubernetes have only one level each, so say that plainly.
- `CLAUDE.md`'s part list doesn't include `systems`. Check `docs/handoff/games.md` and `docs/handoff/systems.md` for wording the agents proposed, as they were told not to edit that file.
- Both notes also list their own unfinished work. The games review only reached git, ssh and sql. Systems' `play` key menu is untested, and it suggests moving some shared code (progress, the terminal proxy, helpers) into core.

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

The owner asked for this. The full suite has grown from about 4 minutes to 14 minutes 24 seconds on the merged branch, and it makes agents and people look stuck while it runs.

**Why it's slow:** most of the time is real work, because every game and Rust level is played for real to prove it. The slowest measured so far are `rust/kv-server` at 108 s, `rust/lock-order` at 35 s, `rust/thread-pool` at 17 s, `rust/echo-server` at 14 s and `ssh/restrict-key` at 12 s. Per the systems note, the first two are slow because their wrong answers wait for real timeouts. A Kubernetes level takes about 50 s, though those only run with `ATHENA_GAMES_DOWNLOADS` set.

**Start by measuring all of it:** `uv run pytest -q --durations=30`, then decide. Ideas to try:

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
| **G1 to G3: Games** | Built, 117 levels | The review only reached git, ssh and sql: read `docs/handoff/games.md`. No person has played the levels |
| **G4, G5: Docker, Kubernetes** | Started, 1 level each | The engines passed their trials. More levels are needed, and the note records a gap in the Docker wrapper's socket |
| **Systems: Rust** | Merged, 40 levels | Two proofs fail (see the top). Read `docs/handoff/systems.md`. C and C++ come later |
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
