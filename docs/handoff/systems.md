# Handoff: the `systems` part

Written when the owner asked this work to stop. All of it is committed on this branch and nothing is half done. Rust is the only language so far, and the owner decides what comes next.

## What this is

`athena systems` teaches systems programming by writing real Rust. The levels follow the chapters of the free Rust book. Each level is a normal Cargo package in the learner's own folder, so they can use their own editor. Athena builds it with the real compiler in the sandbox and runs tests against it, including hidden ones. It never compares text, so any correct solution passes.

Code is in `packages/systems/`, and tests are in `tests/systems/`.

## What's finished

40 levels, and every chapter of the book has at least one. Each has hints, an explanation, at least one solution proven to pass, and at least one wrong answer proven to fail. 32 of the 40 have at least one picture.

| Chapter | Levels |
|---|---|
| 1. Getting Started | 1: `first-fix` |
| 2. Guessing Game | 1: `sum-stdin` |
| 3. Common Concepts | 1: `hex-checksum` |
| 4. Ownership | 4: `moved-string`, `dangling-return`, `push-while-borrowed`, `header-slices` |
| 5. Structs | 1: `semver` |
| 6. Enums | 1: `tcp-states` |
| 7. Modules | 1: `module-paths` |
| 8. Collections | 3: `vec-reserve`, `utf8-boundary`, `top-clients` |
| 9. Errors | 1: `config-errors` |
| 10. Generics, traits, lifetimes | 2: `generic-writer`, `shell-words` |
| 11. Tests | 2: `catch-the-bugs`, `clippy-and-fmt` |
| 12. Command line project (tally) | 3: `tally-counts`, `tally-files`, `tally-pipe` |
| 13. Closures, iterators | 2: `rate-limiter`, `batches` |
| 14. Cargo | 1: `fix-manifest` |
| 15. Smart pointers | 4: `undo-stack`, `shared-config`, `refcell-panic`, `folder-tree` |
| 16. Concurrency | 3: `send-across-threads`, `lock-order`, `thread-pool` |
| 17. Async | 1: `block-on` |
| 18. OOP, trait objects | 1: `log-filters` |
| 19. Patterns | 1: `png-chunks` |
| 20. Unsafe | 2: `sound-wrapper`, `bump-arena` |
| 21. Final project | 2: `echo-server`, `kv-server` |
| Beyond the book | 1: `alloc-hot-spot` |
| Rewrite C in Rust | 1: `adler32` |

Also finished:

- **CLI:** `list`, `show`, `play`, `start`, `path`, `check` (`--watch`, `--json`), `picture`, `hint`, `solution`, `explain`, `error`, `shell`, `needs`, `reset`, `clean`, `forget` and `verify`.
- **TUI page:** runs checks in a worker, watches for saves, and shows pictures on a full-width screen.
- **Pictures:** four drawn kinds (stack and heap, lifetimes, thread timelines, hand-drawn diagrams), plus `trace`, where the steps come from really running a program. `vec-reserve` and `shared-config` use `trace`.
- **Compiler errors:** the real text is always shown, beside a plain-English note and a timeline built from the compiler's JSON spans. `errors.toml` has notes for 33 codes.
- **Part data:** `lessons.json`, `questions.json` and `flag_notes.json` (checked against real `--help`).

## What I found out

- **Reaching the toolchain:** `~/.cargo/bin/cargo` is a rustup proxy that needs `~/.rustup`, and the sandbox has no home folder. So Athena asks `rustc --print sysroot` once, on the host, from `/` so that a `rust-toolchain` file can't change the answer. It binds only that folder, read-only, at `/toolchain`. No level is involved in that call.
- **Keeping cargo's files out of the way:** `CARGO_HOME` and `CARGO_TARGET_DIR` are set to the build folder in Athena's cache, so the owner's real `~/.cargo` is never used.
- **Dependencies:** levels use only `std`, because there's no network. If a learner adds a crate, they get a plain explanation. A vendored set of crates would be possible later.
- **Loopback:** it works inside the sandbox, so the TCP levels are real.
- **mtimes:** copies must not keep file times. cargo trusts them, so swapping a file back to an older one would test the old build. This is why `sync` uses `cp -r`, not `cp -a`, and it rebuilds the crate each time. With no dependencies, that takes under a second.
- **Testing things Rust doesn't make visible:**
  - A counting global allocator proves "no allocations".
  - Pointer ranges prove "a slice of the input, not a copy".
  - `io::pipe()` gives a pipe that's already closed.
  - A second crate with a path dependency proves that a field is private, by expecting the compiler to refuse it.
- **Writing the tests for tests:** the `catches` check puts a bug in the code, and the learner's tests have to fail.
- **A real bug the tests caught:** rebuilding the level list fired a highlight event, which replaced the check result with the level's description. Fixed, using `prevent`.

## Game engine: duplicated on purpose, in small form

Nothing is imported from `athena.tools.games`, because parts never import each other. The two also differ in a basic way. Games keeps state in a sandboxed world and checks it with its own check types. Systems keeps code in the learner's folder and checks it by building and testing a copy.

These are near copies, and could move to core:

| Now in | What | Suggested home |
|---|---|---|
| `systems/progress.py`, `games/progress.py` | Solved-levels file. They differ only in the folder | `core/progress.py` |
| `systems/workspace.py` `_write_new`, `_wipe` | Create without following links, and delete from inside the sandbox | `core/sandbox.py` |
| `systems/session.py` `_proxy`, `_copy_size`, `open_shell`, `games/play.py` | A private pty for a sandboxed shell. This is the one most worth sharing, because it's safety code | `core/sandbox.py` or a new `core/lab_shell.py` |
| `systems/levels.py` `safe_relative`, `_text` | Validating text and paths in level files | `core/` helper |

## The one change to shared code

`core/sandbox.run_in_lab` gained `extra: list[str] | None`: more bubblewrap options, used for the read-only binds. It reuses the existing process killing and disk watching, rather than copying them. Only Athena's own fixed words should go in it, never a level's text. There's no new test for `extra` in the architecture tests.

## What isn't finished or tested

- **`athena systems play` (the key menu) has no automated test.** Nor do `step_through` and `watch` in the terminal. The non-terminal paths are tested. The menu has not been driven by hand through a pty either. `athena systems shell` was driven once, by hand, through a real pty, and worked. It has no automated test.
- **The TUI's watch mode and its `o` shell key aren't tested.**
- **A missing Rust install was only tested by faking it.** This machine has rustup with 1.100.1. No other toolchain or a system package was tried, so the `/usr` sysroot path hasn't been run.
- **Other Rust versions:** the levels' `start_error` codes and Clippy's warnings could change with a new compiler. `athena systems verify` shows that at once, so run it after updating Rust.
- **`sum-stdin` and others aren't checked for style**, only behaviour. `clippy-and-fmt` is the only level with lint and format checks.
- **`send-across-threads` doesn't prove threads are used.** A sequential answer passes. I removed a test that tried to measure this, because it wasn't reliable.
- **`module-paths` doesn't prove the inner module stays private.** `sound-wrapper`'s second-crate trick would do it, and hasn't been added there.
- **Your own levels aren't supported** (nothing like `~/.config/athena/games/`). Levels here are trusted first-party data, and that would need the safety work Games did.
- **Carrying code between project levels:** each tally step starts from a working copy of the last step, not from the learner's own code. The brief says to copy it over if they prefer.
- **Learning links:** all 89 URLs returned 200 when checked by hand. There's no automatic check, so they can go stale.
- **`src/athena/manual.py`** lists where Athena stores data, and doesn't mention systems. It was outside my boundaries, so it needs a line for `~/.local/share/athena/systems/` and `~/.cache/athena/systems/`.

## What to pick up next, and where

1. **Add C.** Add `levels/c/subject.toml` with `locate = "system"`, and levels. `tests/systems/test_new_language.py` already proves a C level through the same code. For compiler errors to get the same treatment, add a parser beside `parse_cargo_json` in `diagnostics.py`, for GCC's `-fdiagnostics-format=json`. Without one, the raw output is shown.
2. **Rust to C.** `port/adler32.toml` is the pattern: the hidden test compiles the other language with `cc` and compares results. No engine change is needed. Going the other way should add sanitizers.
3. **Test `play` through a pty.** `tests/games/test_pane.py` shows how.

## Fragile things

- **Slow proofs:** `kv-server` takes about 100 seconds to prove, and `lock-order` about 35, because their wrong answers wait for real timeouts. The whole set adds a few minutes to `pytest`. Use `-m 'not slow'` while iterating. A plain `pytest` still runs them all.
- **Tests with real timing:**
  - `lock-order`'s start and wrong answer rely on two threads deadlocking, which is nearly certain with `yield_now` and 20,000 rounds, but not strictly guaranteed. If it ever doesn't deadlock, `verify` reports "already solved".
  - `kv-server`'s wrong answer loses updates through a race, with the same caveat. The silent-client test sleeps for 200 ms.
  - Watchdogs are 5 to 10 seconds, so a very loaded machine could fail a correct answer. If these flake, raise the watchdogs first.
- **`can_build()` skips quietly.** Without Rust or bubblewrap, the level proofs are skipped. Set `ATHENA_REQUIRE_RUST=1` on CI so that they fail instead.
- **The pictures are authored by hand**, apart from `trace`. Tests check that they fit and that arrows lead somewhere, not that what they say is right. I read them, and nobody else has.
- **Learners running `cargo test` in their own terminal run level code outside the sandbox.** The README says so. Levels are first party, have no `build.rs`, and a test stops one being added.
