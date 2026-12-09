# Test speed

The task from `docs/handoff/next-session.md`, "make the test suite faster". The full suite had grown
from about 4 minutes to about 14 minutes, and it made agents and people look stuck.

## What changed

- **A plain `uv run pytest` is now the quick run.** It leaves out the tests marked `slow`, which
  are the 157 that play a level for real (`tests/games/test_levels.py` and
  `tests/systems/test_levels.py`, both `test_the_level_really_works`). At the end it prints how many
  it left out and how to run them. It doesn't skip them silently.
- **`uv run pytest --full` (or `ATHENA_FULL_TESTS=1`) runs everything**, and starts the level
  proofs first, the latest Rust chapters first. Without that, `rust/kv-server` (107 s) started late
  and the other workers sat idle waiting for it. That alone took the full run from 199 s to 150 s.
- **Tests run on several workers by default** (`pytest-xdist`, `-n auto --dist loadgroup` in
  `pyproject.toml`). `tests/conftest.py` picks half the cores, at most 6, so a laptop stays usable.
  `ATHENA_TEST_WORKERS=N` sets it exactly. Naming tests with `::`, `--pdb` or `-s` runs in one
  process, so a debugger works as usual. `-n0` forces one process.
- **Naming a test, or picking with `-m`, runs it even if it's slow**, for example
  `uv run pytest "tests/systems/test_levels.py::test_the_level_really_works[rust/kv-server]"` or
  `uv run pytest -m slow -k ssh`.
- **CI runs the full proof and can't quietly skip it.** `.github/workflows/ci.yml` runs
  `pytest -q --full` with `ATHENA_REQUIRE_FULL=1`, `ATHENA_REQUIRE_SANDBOX=1` and
  `ATHENA_REQUIRE_RUST=1`. `ATHENA_REQUIRE_FULL` refuses a run without `--full`, and turns any
  skipped `slow` test into a failure. The one exception is levels on the `container` and `cluster`
  engines, which need `athena games get` downloads (see below). CI also now installs what levels
  need (git, ssh and sshd, jq, curl, iproute2, procps, clippy, rustfmt) and allows unprivileged
  user namespaces, which Ubuntu turns off by default and bubblewrap needs. CI has never run, so
  expect a first round of fixes there.
- **Tests that fill the machine on purpose share one worker**, one at a time:
  `tests/games/test_limits.py` (fork bombs, process limits, a memory hog, filling the disk) and
  `test_after_a_fork_bomb_you_can_still_leave_at_once` in `tests/games/test_lab.py`. They're marked
  `xdist_group("stress")`. Everything else runs alongside them.
- **One warning is filtered**: "This process is multi-threaded, use of forkpty() may lead to
  deadlocks". It only appears under xdist, whose workers have a thread for talking to the main
  process. The tests' child processes only format a string and call `exec`, which is safe on the
  usual (GIL) build of Python. If the suite ever runs on a free-threaded Python, look at this again.

## Measurements

All on the owner's laptop (16 cores, 14 GB), while other agents were also running tests and builds
on it, so each number is rough, by perhaps 10 to 20 percent.

| Run | Code | Wall time | Result |
|---|---|---|---|
| Before: `pytest -q`, one process, everything | `linux-poweruser` at `13a93d4`, before the crash fix | 827 s (13 min 47 s) | 3 failed, 2947 passed, 5 skipped. Only 20% of one core was busy: most of the time is waiting |
| Before, merged code: everything in one process (`--full -n0`) | after merging the crash fix | 787 s (13 min 6 s) | 2981 passed, 5 skipped |
| Quick, one process (`-n0`) | before the crash fix | 340 s | the known `test_json_output` failure only |
| **Quick default: `uv run pytest`** (6 workers) | merged | **70 s**, three runs in a row: 70, 70, 70 | 2826 passed, 3 skipped, all three times |
| Full, 6 workers, collection order | merged | 199 s | 2981 passed, 5 skipped |
| **Full: `uv run pytest --full`** (6 workers, longest first) | merged | **150 s** | 2981 passed, 5 skipped |

Free memory never dropped below 8.5 GB during the full parallel runs, with six Rust builds at once.

Slowest single tests, which set the floor for a full run: `rust/kv-server` 107 s, `rust/lock-order`
35 s, `rust/thread-pool` 17 s, `rust/echo-server` 14 s, `ssh/restrict-key` 11 s. In the quick run
the slowest is `test_recipes_ui.py::test_recursive_is_off_until_turned_on` at about 10 s.

## How to run the full proof

```sh
uv run pytest --full                       # every test, every level played for real, ~2.5 min
ATHENA_REQUIRE_FULL=1 ATHENA_REQUIRE_SANDBOX=1 ATHENA_REQUIRE_RUST=1 uv run pytest --full
                                           # as CI does: anything skipped is a failure
```

Before a release, also play the Docker and Kubernetes levels, which need downloads. Nothing else
proves them for real:

```sh
uv run athena games get docker
uv run athena games get kubernetes
ATHENA_GAMES_DOWNLOADS=~/.cache/athena/games/downloads uv run pytest --full
```

The tests replace `XDG_CACHE_HOME`, so they only find the downloads through that variable
(`downloads.OVERRIDE`). It turns on `tests/games/test_live_backends.py` and the two level proofs
that skip without it. `athena games verify FILE` and `athena systems verify` prove one level the
same way the tests do.

## Found along the way: a flaky level

`git/review-diff` fails about 1 run in 5, alone and in one process, so this isn't caused by the
workers. Its wrong answer 2 is `game answer "$(git rev-list --count main)"`, which is 1 plus a random
2 to 5 news commits. The right answer is a random 2 to 5 gift files. They're equal about 3 times
in 16, and then the wrong answer passes and the proof fails. A fix is in the level's content, which
the games agent owns: for example make main's commit count always differ from the gift count, or
pick a different wrong answer. I didn't change it.

## Ideas not taken, and why

- **Shorter timeouts for wrong answers.** `kv-server` and `lock-order` are slow because their wrong
  answers wait for real timeouts, but those timeouts are in the levels' hidden tests (level content:
  `set_read_timeout(5 s)` in `ch21/kv-server.toml`, `recv_timeout(10 s)` in `ch16/lock-order.toml`).
  With workers, they no longer add to the run's length beyond the one longest test, so the gain
  would now be about a minute off the full run. It's also a trade with flakiness under load, since a
  learner's slow but correct server must not be failed. If the systems agent wants it: try 2 s for
  `kv-server`'s read timeout and 5 s for `lock-order`, then run the proof 20 times with
  `ATHENA_TEST_WORKERS=6` and other load.
- **Sharing Rust build output between proofs.** Each proof builds a tiny crate with only the
  standard library, so most of the time is running tests and waiting, not compiling. Sharing a
  `target` folder would let one proof's leftovers be read by another, and with workers it would
  also make proofs wait on cargo's lock. Not worth the risk.
- **Only re-proving levels whose files or the engine changed.** The engine is most of the code a
  proof depends on (the sandbox, the lab, verify, the shell hooks), so nearly every change would
  re-prove everything anyway. And a saved "it passed" can go stale in ways a hash misses, like a new
  version of git or cargo on the system. With the full proof at 2.5 minutes, it isn't needed.

## Proposed text for CLAUDE.md and README.md

These files belong to another agent this round, so here's the text to put in.

**CLAUDE.md, Commands block**, in place of the `uv run pytest -q` line:

```sh
uv run pytest -q                # the quick run, about 1 to 2 minutes. Leaves out level proofs
uv run pytest -q --full         # everything, with every level played for real, about 3 minutes
```

And in the 3.13 line: `... --extra snip pytest -q --full`.

**CLAUDE.md, Working on it**, a new bullet:

- **Tests:** a plain `pytest` leaves out the tests marked `slow`, which play levels for real, and
  says so. Run `--full` before you finish anything touching levels, the sandbox, the lab or
  `verify`. CI always runs `--full` and fails if a level proof skips. Tests run on up to 6 workers.
  Naming one test runs it in this process, and `-n0` forces that. A test that fills the machine on
  purpose (fork bombs, filling the disk) goes in `xdist_group("stress")`, so it runs alone.

**README.md, Development**, after the code block:

`uv run pytest` is the quick run, and leaves out the tests that play every level for real. Run
`uv run pytest --full` for those. CI always runs the full set.
