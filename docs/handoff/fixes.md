# Handoff: the three failing tests, crash reports, and the merge leftovers

All on this branch, based on `linux-poweruser` at `13a93d4`.

## The two Rust proofs: found and fixed

**Cause.** Under pytest, `tests/conftest.py` points `XDG_RUNTIME_DIR` at an empty temporary folder. `systemd-run --user` can't reach your user manager without it, so `sandbox.lab_scope()` returns nothing, and `run_in_lab` falls back to `lab_limits(memory=True)`, which sets `ulimit -v` to 2 GiB. A direct run outside pytest gets the cgroup scope instead, with no `ulimit -v`. That's why both levels passed outside pytest. The games changes to `lab_limits` kept the same defaults and weren't the cause.

`ulimit -v` limits address space that's only reserved, not memory really used. Each level hit it differently:

- **`rust/catch-the-bugs`:** since Rust 1.90, rustc links with the bundled `rust-lld`. It starts a thread per core (16 here), and glibc reserves a 64 MiB malloc arena for each thread. Making a thread then failed. The full output, which had been cut off, was `terminate called after throwing an instance of 'std::system_error' what(): Resource temporarily unavailable` from `rust-lld`, then `collect2: fatal error: ld terminated with signal 6`. Only some builds hit it, which is why the first `tests` check passed and a later `catches` build didn't.
- **`rust/thread-pool`:** wrong answer 1 starts a thread for every job, and joins them only when the pool is dropped. A thread that has finished but hasn't been joined keeps its 2 MiB stack, so 1000 jobs reserve about 2 GiB. `thread::spawn` failed with EAGAIN, the job panicked while holding the mutex, and the poisoned lock then panicked again in `Drop`, which aborts. The level was really fragile: the message a learner got depended on how much address space their machine allowed.

This isn't only a test problem. Anyone without systemd's user cgroup delegation, and CI, gets the same fallback. Rust levels were broken for them.

**What changed:**

- `levels/rust/subject.toml` sets `MALLOC_ARENA_MAX=2` in the Rust sandbox. With that, `rust-lld` links fine under the 2 GiB cap. `-C link-arg=-Wl,--threads=1` also worked, but it only helps the linker and slows linking. **No limit was loosened:** the fork-bomb limit (`ulimit -u`, `TasksMax`) and both memory limits are unchanged.
- `thread-pool.toml`'s hidden tests use 200 and 100 jobs, not 1000 and 500. A pool with a thread per job then fits under the cap, and fails the thread count test with its real message, "three workers should do all the jobs, and 100 threads did", on both the cgroup path and the fallback. Correct pools are tested the same way, with fewer jobs. A comment in the test says why. The proof itself is unchanged.

Checked: both proofs pass under pytest, and all of `tests/systems` passes (165 tests, all 40 level proofs).

## Crash reports from the sandbox

Lab programs that crashed were filling KDE's crash viewer. `ulimit -c 0` stops core files, but this machine's `core_pattern` pipes to systemd-coredump, and the kernel ignores the core limit for a pipe. So every abort was still recorded: rust-lld, thread-pool's test binary, and levels whose wrong answers abort on purpose (`athena_arena` from `bump-arena`, `athena_stack` from `undo-stack`).

The kernel skips the crash reporter when the core limit is exactly 1 byte. It has done that for a long time, to stop recursive crashes. bash's `ulimit -c` counts in kilobytes and can't set 1 byte, so `sandbox.NO_CRASH_REPORTS` runs `prlimit --pid $$ --core=1:1` first. If prlimit is missing or fails, `ulimit -c 0` is the fallback. It needs no root and changes nothing on the system. It's used by `lab_limits` (games and systems labs) and by recipe runs. Athena's own isolated worker keeps normal crash reports, since a crash there is a bug in Athena.

Checked: on this machine, an abort with a limit of 0 was recorded and one with 1 byte wasn't. Aborts in a lab (writable and read-only) and in a recipe left no record on either limit path. Rerunning `bump-arena`, `undo-stack`, `thread-pool` and `catch-the-bugs` gave "No coredumps found" for that window. `tests/core/test_crash_reports.py` checks the limit is exactly 1 byte, and that the fallback is 0.

Limits of this:

- With the fallback (no `prlimit`), or if a program inside lowers its own limit to 0, aborts still show up in `coredumpctl`. Wrong answers that abort on purpose would then be recorded.
- The kernel still writes one line to its log for each crash it skips, like `coredump: 2(sh): RLIMIT_CORE is set to 1, aborting core`. That's in `journalctl -k`, not the crash viewer.
- Records from before this change are still there. `coredumpctl` lists them, and only the owner can remove them (`journalctl --vacuum-*`, or files in `/var/lib/systemd/coredump/`, which need root).
- **Phase 6's planned coredump and crash-loop checks** would have counted every lab and test crash as a crash on the machine. With this fix they shouldn't see them, but they should still ignore executables under `/lab/` and `/toolchain/`, for systems on the fallback.

## The JSON test

These now take `--json`: `systems show`, `hint`, `solution`, `explain`, `error` and `verify`. Each prints one report, also when it fails. These have a stated reason in `NO_JSON`: `play`, `shell` and `picture` (they use your terminal), `reset` and `forget` (they ask first), `start` and `path` (they print a path), and `clean` (one change).

## The merge leftovers

- `manual.py` `FILES` lists `~/.local/share/athena/systems/` and `~/.cache/athena/systems`.
- The README's "What it does" mentions Docker and Kubernetes, saying plainly there's one level each so far, and Rust through `athena systems`.
- CLAUDE.md's part list includes `systems`. Neither agent's note proposed wording, so it follows the existing line.

## Still left

- The games review (only git, ssh and sql were reviewed), systems' untested `play` key menu, and moving shared code into core. These are in `games.md` and `systems.md`, and weren't part of this.
- The tests use the fallback path because of conftest's `XDG_RUNTIME_DIR`, and that's how this bug was caught. The cgroup path is proven only where `tests/games/test_limits.py` uses a real scope. It might help to run the level proofs both ways, but that doubles their time.
