# Athena: plan to evolve it into a Linux power-user tool

This is the working plan, kept in the repo so it changes with the code. Measurements were taken on one Fedora machine, so read them as indications, not benchmarks.

**The call:** stay Python. "Starts at login" needs no resident process. Rust only enters for something that truly must stay resident, or under the other gates in 1.4.

**Progress on `linux-poweruser`:**
- **Done:** Phases 0 to 3b, G1, G2, G3, M1, M2, M3, Phase 4, the machine overview (6b), questions (6c), `athena collect`, warnings (4.15), bottlenecks (6), dnf packages (part of 7), `athena cmd` (8), tips (10, without witness-tested rewrites), improvements, `doctor` and `debug-bundle` (11), and the repositioning text (12). Overview findings suggest game levels (`practice.json`).
- **Done on 2026-12-09:** general command help (8: Linux ideas, a switch per part, install hints for five distros, a 178-pair man table with none wrong); the grouped sidebar and the first 27 permanent rule ids (5b); the tips program check, `level`, `wrong`, `pause` and `--alternatives` (10); the review of every game subject, now 139 levels; the Rust level fixes and keeping sandbox crashes out of coredumpctl; a quick default test run (about 70 s) with `--full` for every level proof (about 3 min). At the owner's request: CTF ideas off by default with a tip in challenge folders, clearer page titles, and a readable overview with `--brief`.
- **Planned, not built:** recon (`docs/recon-plan.md`, decisions 51 to 63), which is next, and then an agent harness (`docs/agent-harness-plan.md`, decisions 65 to 79). The owner decided against an MCP server for now (decision 64), so decision 14 stands.
- **Started, more to do:** Docker and Kubernetes (G4 and G5, one level each, downloads approved by the owner), and the `systems` part (Rust, 40 levels).
- **Added at the owner's request:** optional login start (Phase 9), as `athena background`: warnings about changes (4.15) and boot history. Off by default.
- **Left out on purpose for now:** apt and pacman backends, sorting tests by part so each part is proven alone in CI, splitting flag notes by part, and the external plugin protocol.
- **Waiting on a person:** playing the levels, and running `athena collect` under real sudo.

**Measured, on one machine, by `scripts/bench.py` and timing the real commands:** the flag search went from 1,591 ms to 248 ms on 4 MiB, and the bash hook from about 900 µs to 30 µs per prompt. An earlier figure here said `athena decode auto` went from 360 ms to 120 ms. That was wrong: the script only imported the module and never ran the command. The real time was about 275 ms before Typer was pinned (see the numbers in the commit that pinned it).

**Rust, checked again with measurements:** most slow time and memory is in other programs, like `dnf` (214 MB) and `journalctl` (52 MB), which Rust can't change. A prototype scanner was about 4 to 11 times faster on base64 and hex, and slower on prefixes, but files of 1 MiB or more already go to `strings | grep`. The owner chose to skip Rust. A small always-running watcher, at 2.3 MB against Python's 9 MB, is still the most likely reason to revisit that, for instant warnings.

**Owner's decisions so far:**
- Work happens on `linux-poweruser`, phase by phase.
- Starting at login is optional and off by default (decision 17).
- Tips read a terminal's commands when it closes, and only speak up for serious time saves or missed commands and flags. All of it can be turned off (4.10.7, which replaces the hourly learning in 4.9 and the tip thresholds in 4.10.3).
- Athena gives a general overview of the machine (4.12), and answers plain-English questions (4.13), without AI.
- Athena never runs as root in general. A person can run `athena collect` with sudo to gather read-only data (4.14).
- Games for learning tech skills, and installing only the parts you want, are planned in section 7. The owner chose this order: games and modularity before the system tools.

---

## 1. Architecture recommendation

### 1.1 What I measured

All of this ran on this machine: Python 3.15.2, a lightly used desktop, in-memory or read-only, no files written. It's one machine and one main corpus, so read these as indications, not benchmarks.

**Startup and memory**

| Step | Time |
|---|---|
| `python -c pass` | 12 ms |
| `import typer` | 85 ms |
| `import textual.app` | 228 ms |
| `import athena.cli` (every CLI call does this) | 273 ms |
| `athena --help` | 286 ms |
| `athena decode auto ...` | 361 ms |
| TUI ready, headless (169 ms import + 278 ms) | about 450 ms |
| TUI page switch, headless | 154 ms |

- Memory: the CLI uses 44 MiB and the headless TUI 60 MiB. A steg scan of an 11.6 MiB PNG peaked at about 400 MiB.
- Cause of slow startup: `cli.py:176` calls `tool.cli()` for every tool, which defeats the lazy loading `core/tool.py` promises. `athena.tools.osint.cli` alone costs 47 ms.

**Flag scanning, the real hot path**

`find_flags` on a real 32 MiB binary (`libjavascriptcoregtk`):

| Measurement | Result |
|---|---|
| Whole call | 8.6 s, or 3.7 MiB/s |
| In-regex share | over 99% (`findall` took 8.655 s of 8.722 s) |
| `_KNOWN` forward / on reversed data | 5,572 ms / 4,583 ms |
| `_GENERIC` | 313 ms |
| `_BASE64_TOKEN` | 476-668 ms |
| `_HEX_TOKEN` | 685-993 ms |

Pure-Python alternatives I tried:

- **Anchor on the literal `{` and look backwards.** This replaces `_KNOWN` and `_GENERIC` and took **10 ms** instead of about 5,900 ms. Results were identical on the binary (zero hits) and on a 4 MiB seeded test with 3,000 inserted strings across 17 edge cases (1,969 known and 1,382 generic matches, exact list equality).
- **Stop base64 at the 500-token cap.** `finditer` plus `islice` took 4 ms instead of 668 ms.
- **Hex with the same cap:** no gain (993 ms). This corpus has fewer than 500 hex tokens.
- **`translate` plus `split` for tokens:** slower (929 ms), so I dropped it.

Estimated total after fixes is about 1 s per 32 MiB, roughly 30 MiB/s. This is a sum of parts, not an end-to-end run.

Other results on this path:

- **Worst-case inputs:** nine crafted 1 MiB inputs took 270-470 ms each, with no catastrophic backtracking in the shipped patterns.
- **Large files:** `strings | grep` (the `flags` recipe) took 273 ms on the same 34 MB file. Files of 1 MiB or more are already delegated to it when bubblewrap is available.
- **Steg:** the 11.6 MiB PNG took 3.9 s, of which 3.3 s was the same regex path. Pillow decoding took 0.24 s.
- **CTF scan of all six test challenges:** 65 ms in-process.

**Process costs**

| Step | Time |
|---|---|
| Spawn `true` | 0.8 ms |
| `bwrap` + `true` | 7 ms |
| `isolated.stream` on a tiny challenge | 73 ms, nearly all Python import |

**The worker in the sandbox (tested)**

| | Outside sandbox | Inside sandbox |
|---|---|---|
| Import | about 53 ms | 52 ms |
| Scan of the 11.6 MiB PNG | 3,934 ms | 3,835 ms |

There's no measurable overhead. `~/.ssh` was absent inside, and a network connection failed with "Network is unreachable". Nested `bwrap ... true` returned 0, but I tested only `true`, not a full recipe.

**System tools**

| Command | Time |
|---|---|
| `rpm -qa` | 1,241-1,739 ms |
| `systemd-analyze blame` | 739-1,738 ms |
| `systemd-analyze critical-chain` | 925-1,177 ms |
| `journalctl -p err -n 50 -o json` | 34 ms warm, 1,392 ms cold |
| `coredumpctl --json=short` | 199 ms |
| `rpm -V coreutils` | 202 ms |
| `systemctl --failed --output=json` | 72 ms |
| `sensors -j` | 24-31 ms |
| `lsblk -J -O` | 10 ms |

Rust wouldn't speed up `rpm`.

**New for the background and shortener ideas**

| Idle process, blocked in a read, 10 s window | RSS | PSS | Anon | CPU ticks | Wakeups |
|---|---|---|---|---|---|
| `python -I -S`, bare | 8.8 MiB | 3.3 MiB | 2.7 MiB | 0 | 0 |
| `-I -S` + select, json, re, hashlib, sqlite3 | 15.0 | 6.2 | 5.1 | 0 | 0 |
| `-I` + os, json, re | 11.6 | 5.5 | 4.7 | 0 | 0 |
| venv + `athena.core.terminal` and `cli_assist` | 23.3 | 13.3 | 12.0 | 0 | 0 |
| venv + `athena.cli` | 44.3 | 31.1 | 28.2 | 0 | 0 |

So **a blocked Python process costs no CPU and no wakeups. The cost is memory.** Polling is what would cost wakeups: `Watcher.follow` and `app.py` sleep 0.3 s in a loop, which is about 3 wakeups a second. That's fine while a person has an assistant open, and unacceptable if resident.

| One-shot and hook cost | Result |
|---|---|
| `python -I -S -c "import json,re,sqlite3"` | 26 ms |
| venv `import athena.core.terminal` | 45 ms |
| venv `import athena.core.cli_assist` | 111 ms |
| **Prototype ingest: 1,000 commands into a 5,000-shape JSON store** | **87 ms wall, 85 ms CPU, 17.0 MiB peak RSS, 252 KB JSON** |
| zsh hook, marker absent | 17 µs per prompt |
| **bash hook, marker absent (today's hook)** | **1,197 µs per prompt, because it forks for `$(history 1)` even when off** |
| Secret-skip check plus append to `/dev/null` | 13 µs zsh, 22 µs bash |
| `man -P cat PROGRAM` across 43 programs | median 52 ms, range 13-217 ms |

Also observed:

- `Linger=no`, 4 existing user timers.
- `$XDG_RUNTIME_DIR` is a 1.5 GiB tmpfs, and swap here is zram only.
- **Man-page parsing test:** covered below in 4.11.

**Codebase facts**

- 108 source files, 17,885 lines. 61 test files, 8,435 lines.
- 963 tests collected, from 660 test functions. 148 `run_test` calls drive Textual.
- One author, 21 commits, 3 distinct commit dates, first commit 2026-12-06. No CI (`.github` is absent).
- `.venv` is 335 MiB, of which 244 MiB is the optional PySide6.

### 1.2 Where memory safety actually matters

| Code touching hostile bytes | Language | Sandboxed today? |
|---|---|---|
| binwalk, exiftool, steghide, strings, git, objdump, `marshal` in `ctf/bytecode.py` | mixed | **Yes** |
| Pillow and its bundled decoders (`steg/media.py:154`, `screen/*`) | C | **No** |
| zlib, bz2, lzma (`ctf/deeper.py`, `core/media.py`) | C | **No** |
| zxing-cpp (`screen/qr.py`), tesseract via pytesseract | C++ | **No** |
| `re`, `zipfile`, `tarfile`, `struct`, `html.parser`, Athena's own parsers | Python, with `re` in C | **No**, but mostly already memory-safe |
| Parsing `/proc`, rpm and systemd output (new domains) | any | Can't be: it needs the host's view |
| Parsing command shapes and man pages (new) | Python | Not needed: pure text handling in a memory-safe language |

The findings that matter most:

- **`core/isolated.py` protects the UI, not the user.** It's a plain subprocess with full home and network access. On the CLI, `recipe_scan.collect` (line 405) runs analyzers in the main process.
- **Pillow is the exposure.** A Pillow exploit today runs as you, with your SSH keys.
- **A sandbox needs a safe return channel.** `isolated.py` calls `pickle.load` on the worker's stdout. That adds nothing today, because both sides have the same rights. Once the worker is sandboxed, that pickle would be a sandbox escape, so it must become JSON. Rust doesn't fix this class of bug. A protocol change does.
- **A Rust rewrite doesn't remove the need for the sandbox.** tesseract, exiftool, binwalk and steghide all stay external.
- **The new domains' main risks aren't memory bugs.** They are wrong advice, command injection through names, secrets in stored data, and annoying people. Rust helps with none of those.

### 1.3 The options compared

Costs are my judgement, not measurements.

| | **A. Stay Python** (recommended) | B. Python + PyO3 extensions | C. Full Rust (ratatui/clap) | D. Rust core + plugin processes |
|---|---|---|---|---|
| **Migration cost** | Small: about 50 lines for the regex fix, a few hundred for the worker | A + Rust CI, wheel builds, release pipeline | Very large: 18k lines, all tools, the TUI, new tests. Likely many months for one person | As C for the host, plus a protocol and ported tools |
| **Lost** | Nothing | Contributor ease on those modules; plain `uv tool install` from a checkout | Textual pages, CSS and themes, Pillow, the 148 pilot tests, most of the 963 tests, `screen/snip`, and speed of change while the product's direction is moving | As C. Python tools could survive as plugins, at the cost of two runtimes |
| **Gained** | Sandbox and speed fixes now | Fast, linear-time regex; safer decoders | About 1-10 ms startup, single binary, low memory | The same, plus language-neutral plugins |
| **Background cost (idea 1)** | Zero resident with one-shots; about 85 ms CPU per ingest | Same | Could be resident cheaply, but nothing requires residency | Same as C |
| **Linux distribution** | `uv tool install`; needs uv and a Python. COPR or RPM possible (not checked) | Harder. `core/update.py` reinstalls from the checkout, so users need cargo or you ship per-architecture wheels | Best: static binary, RPM, deb, AUR | Good for the host, plugins vary |
| **Third-party tools** | Recipes and external programs speaking the contract | Same | Recipes and external programs | External programs are the main route |
| **Contributor ease** | Highest; the audience is learners | Mixed | Lower | Mixed |

**Why not the others:**

- **C and D** spend the most on the wrong thing. Time goes to `rpm`, regex design and external tools, and the memory-unsafe code that runs most risk stays after a rewrite. The project is days into its history and about to change shape.
- **B** is the most defensible Rust option, and I'd revisit it first. But its main target just got about 590x faster in pure Python on `_KNOWN` and `_GENERIC`, the sandbox gives broader protection, and it would break the checkout-based install and `athena update` unless you ship wheels.

**What Rust really is better at:**

- **Startup.** 273 ms can drop to perhaps 100-130 ms with lazy loading (estimate), but not single-digit. The design below never starts Athena per prompt or per shell, so this no longer blocks anything.
- **Single binary.** This matters for a doctor tool. Your `.venv` links to `/usr/lib64/python3.15`, so a broken system or Python upgrade can break the tool you'd use to diagnose it. A background unit makes that worse: it would silently fail. Mitigate with uv-managed Python, and a `ConditionPathExists` on the interpreter.
- **Being resident.** Bare Python is 8.8 MiB RSS. I'd expect a small Rust daemon at roughly 1-3 MiB (not measured).
- **Guaranteed linear-time regex.** Useful for the user-written `clue` patterns, which I didn't test against hostile output.

### 1.4 Does "starts at boot" change the recommendation? (revised)

**No, it doesn't change Python.** My earlier numbers looked like a conflict, because they described the wrong thing:

- The 44 MiB and 273 ms figures are for the full CLI. A background job doesn't need Typer, Rich or Textual. A stdlib-only ingest used 17 MiB peak and 85 ms CPU, then exits.
- Hourly, that's about 2 s of CPU a day and zero memory between runs. Rust would improve an already negligible number.
- Blocked Python costs no wakeups. The only thing Python can't do is be resident and tiny.

**But it does sharpen the Rust trigger.** I set the resident budget at **5 MiB RSS**, which is what I think "tiny" means to someone looking at `top`. Bare Python (8.8 MiB) can't meet it, so:

> **If a feature truly must stay resident, it's a small Rust helper speaking the contract, not a Python daemon. Everything else stays Python.**

| Evidence | Then do this |
|---|---|
| **A feature needs a resident listener**, for example kernel PSI triggers for live pressure alerts, or D-Bus signals. Hourly one-shots and reading on demand aren't enough | **Small Rust `athena-probe`**, RSS under 5 MiB, zero polling, external program speaking the contract. **This is the most likely way Rust enters** |
| One-shots exceed the budgets in 4.9 on real machines after profiling | Port the ingest only, to Rust |
| After the fixes, a pure function still costs over 2 s on a typical file | PyO3 for that function, with a Python fallback |
| Bubblewrap can't run on a large share of target distros (I recall Ubuntu's AppArmor restricting user namespaces, not tested), so Pillow runs unsandboxed there | Memory-safe decoders via PyO3, or refuse those formats |
| Users can't install because of Python/uv, or `doctor` or the background job fails on broken systems | Static Rust `athena-probe`. Still no rewrite |
| Something legitimately needs to run per prompt, beyond the shell hook | Rust front-end for that path only |
| Python parsing exceeds about 20% of a `doctor` run in real traces | Profile first, then consider PyO3 |
| Contributors who'd write Rust appear and Python ones don't | Revisit D after 1.0 |

### 1.5 What I could not measure

- Rust performance: building would write files, which this task forbids. All Rust figures are estimates.
- `dnf5` itself. It may write logs and cache, so I read man pages only.
- `apt` and `pacman`: not on this machine. Every command listed for them is from memory.
- Real-terminal TUI latency, and the full test-suite runtime (documented as about 3.5 minutes; I ran only `--collect-only`).
- Behaviour on other distros, install success, or the sandboxed worker with the full CTF flow.
- **The real systemd units.** I created none, so unit CPU accounting, timer behaviour and logout ordering are from documentation and memory. Whether sandboxing directives like `PrivateNetwork` work in user units must be verified.
- **Appending to a real tmpfs from the hook.** I timed appending to `/dev/null`, not the runtime folder.
- **Real user acceptance of tips.** No test here can show whether tips annoy people. The rates in 4.10 are starting values.
- One man-parser test pair (the `rm` flag) was dropped because a safety check read its text as a deletion. Nothing was deleted.

---

## 2. Target architecture

### 2.1 Layers

Keep `tools/` where it is, so `athena ctf ...` keeps working with no move at all.

```
src/athena/
  contract/    stdlib only: Report, Finding, Evidence, Action, FlagNote, exit codes, writer, schemas/
  host/        settings, paths, sanitize, browser, clipboard, terminal, update, distro detection
  safety/      sandbox, worker (was isolated), probe runner, action policy, redaction
  background/  stdlib only: tick entry point, spool ingest, unit templates. No Typer, Rich or Textual
  engine/      registry, Tool, Domain, recipes, recipe_scan, history, progress, learning,
               ranking, assist engine, flag notes, render (was report)
  domains/
    ctf/       domain.py, flags, layers, media, context_words, wordlists, ranking rules,
               writeup, assist handlers, flag data, data/, recipes/
    system/    domain.py, collectors/, rules/, data/
    packages/  domain.py, backends/{dnf5,apt,pacman,flatpak}.py, rules/, data/
    cli/       domain.py, assist handlers, command explainer, risky-command rules,
               man parser, shapes, shortener catalogue, tip selection, data/
  tools/       one folder per command, as now: ctf, steg, decode, web, wordlists, indicators,
               osint, screen, recipes, plus system, packages, cmd, tips, background
  tui/         shell, pages, widgets
```

### 2.2 How a domain plugs in

A domain is a shared library plus a manifest. A tool stays the user-facing command, and gains one field:

```python
@dataclass(frozen=True)
class Domain:
    name: str
    title: str
    kinds: Mapping[str, KindInfo] = {}  # label, order, contract class
    categories: Mapping[str, str] = {}  # category -> display name, learning topic
    rules: Callable[[], Sequence[Rule]] | None = None  # the catalogue
    plan: Callable[[list[Finding]], Plan] | None = None  # ranking and "start here"
    inspect_output: Callable[..., Iterator[Finding]] | None = None  # recipe output hook
    on_command: Callable[[Command, Session], list[Suggestion]] | None = None
    placeholders: Mapping[str, Callable] = {}  # {wordlist:x}, {context}
    flag_notes: Path | None = None  # curated flag explanations
    background: Callable[[TickContext], None] | None = None  # work allowed in the tick
    data_dir: Path | None = None  # learning.json, lessons.json
    recipes_dir: Path | None = None
```

`Tool` gains `domain: str`. It defaults to `"ctf"` while existing tools are converted, then becomes required in Phase 5.

### 2.3 Import rules (replacing the current ones in `tests/test_architecture.py`)

| Layer | May import |
|---|---|
| `contract` | stdlib only |
| `host` | `contract` |
| `safety` | `contract`, `host` |
| `background` | stdlib, `contract`, `host`, `safety.probe`, and domain modules marked stdlib-only |
| `engine` | `contract`, `host`, `safety` |
| `domains/X` | the above. **Not** other domains, tools or `tui` |
| `tools/X` | the above, **its own domain only**, and `tui` |
| `tui` | `contract`, `host`, `safety`, `engine`. **Not** domains or tools |
| `cli.py` | the same as `tui`, plus `tui` |

- **Kept:** tools never import each other, and `core`/`tui` never import tools.
- **Consciously changed:** "anything two tools need goes in `core/`" becomes "goes in their domain, or in `engine` if truly general".
- **New tests:**
  - No AI client libraries anywhere (`openai`, `anthropic`, `ollama` and similar).
  - No `httpx` or `socket` in `domains/system`, `domains/packages`, `domains/cli` or `background`.
  - No `subprocess` in those either; they must use `safety.probe`.
  - After a tick, `typer`, `rich`, `textual`, `httpx`, `PIL` and `yaml` aren't in `sys.modules`.

### 2.4 Where today's `core/` goes

| Today | Goes to | Note |
|---|---|---|
| `findings.Finding`, `Kind` | `contract/finding.py` | Fields added; kinds become domain-registered |
| `findings.only_child`, `skipped_*`, `scanned_inside` | `engine/filescan.py` | Mentions of "challenge" become parameters |
| `findings.command_is_available` | `safety/actions.py` | |
| `report.py` | `engine/render.py` | Flag-specific printing moves to `domains/ctf/render.py` |
| `next_steps.py` | `engine/ranking.py` + `domains/ctf/ranking.py` | See 2.5 |
| `flags.py`, `layers.py`, `media.py`, `context_words.py`, `writeup.py` | `domains/ctf/` | `writeup` depends on flags |
| `wordlists.py` | `domains/ctf/wordlists.py` | `sandbox.py:27` must stop importing it |
| `recipes.py`, `recipe_scan.py`, `history.py`, `progress.py`, `filetypes.py` | `engine/` | See 2.5 |
| `learning.py` | `engine/learning.py` | Data files split per domain |
| `cli_assist.py` | `engine/assist.py` + `domains/ctf/assist.py` + `domains/cli/assist.py` | Keep the tuned `Session` and limits |
| `sandbox.py`, `isolated.py` | `safety/` | |
| `settings`, `paths`, `sanitize`, `browser`, `clipboard`, `terminal`, `update`, `disclaimer` | `host/` | `terminal.redact` moves to `safety/redact.py` |
| `registry`, `tool`, `suggestion` | `engine/` | |

**A shim trap to plan for.** 41 test files have 86 import lines from `athena.core`, and tests monkeypatch module attributes (for example `recipes.BUILTIN_DIR` in `conftest.py`). A `from x import *` shim makes monkeypatching silently do nothing. Shims must alias the module: `sys.modules[__name__] = real_module`.

### 2.5 CTF things leaking into core, and the fix for each

| Leak | Location | Fix |
|---|---|---|
| Flag search on every recipe's output | `recipe_scan.py:191-210` | `Domain.inspect_output` |
| English title regexes as ranking logic | `next_steps._PRIORITIES`, `_FORMAT_TITLE`, `_how` | Move to `domains/ctf`; key on `rule` IDs over time |
| Logic matching on title text | 12 sites, including `report.py:79,81,117,156`, `progress.py:100`, `learning.py:103`, `analysis.py:459,660`, `findings.py:120` | Explicit `rule` field |
| `_print_flags`, "Possible flags", "Check a flag..." | `report.py`, `analysis.py:435-437` | Domain renderer and status text |
| Topic regexes and pwn/rev/web categories | `learning._TOPICS`, `_CATEGORIES` | `Finding.learn` set explicitly; regexes stay as a CTF fallback |
| `flag_prefix` as a first-class field | `Progress`, `recipe_scan`, `analysis.py`, `HAS_FLAG_PREFIX` | Generic `options` mapping. Keep loading old files via `FORMAT_VERSION` |
| Sections hardcoded | `RECIPE_SECTIONS`, `_own_recipe("ctf", ...)`, `_script` and `run_suggestion` in `cli_assist.py` | Hooks; each domain owns its sections |
| Fedora-only `PACKAGES` with CTF tools | `cli_assist.py` | Per-domain data, per-distro mapping |
| `{wordlist:}`, `{context}`, `/challenge` | `recipes.py`, `sandbox.py` | Placeholder providers; sandbox path as a parameter |
| Product text | `cli.py` ROOT_HELP and `explain`, `welcome.py` TAGLINE, `manual.py` | Generated from domains; new positioning |

`summarise` in `tools/ctf/findings.py` is already local and fine: a good model for a domain owning its own overview.

### 2.6 Rules from CLAUDE.md

All carry over, except the hook sentence that changes under opt-in (4.10.5). Add these:

- System checks only read.
- Everything a check runs goes through `safety.probe`.
- Python checks on untrusted files run in the sandboxed worker.
- Every finding has a stable rule ID, and every command has `--json`.
- Suggested commands declare their effect.
- **Athena has no resident process. Background work is opt-in, one-shot, and within published budgets.**
- **The shell hook must never block, slow or print into the shell, except for the single opted-in tip line.**
- **Stored command data is shapes and counts by construction, never raw commands.**
- **Athena never guesses a flag's meaning, and never suggests a shorter command it can't show is equivalent.**
- **Unknown programs are never run to learn about them.**

### 2.7 How third parties add tools

1. **Recipes**, as now. Bash, sandboxed, a new folder makes a new section.
2. **External programs** speaking the contract, in `~/.config/athena/plugins/<name>/plugin.toml`. Athena runs `command describe` and `command run`, reads NDJSON and validates it. All plugin output is untrusted, and the host **forces `safe_to_run: false`** on any action a plugin supplies. File-analysis plugins run in the sandbox. This route supports Rust.
3. **No in-process Python plugins before 1.0.** They'd get full trust and freeze your internal API.

---

## 3. Machine-readable output contract

### 3.1 What exists today and what's missing

| Today | Gap |
|---|---|
| `print_json` writes a bare list of `Finding.to_dict()` plus `resources` | No version, envelope, tool, host or status |
| `Finding`: path, kind, category, title, detail, commands, files | No stable ID, severity, confidence, evidence or structure. `key` includes the title, which holds the flag value |
| `commands` are plain strings, possibly multi-line scripts | No effect, privilege, network, availability, preview, undo or flag information. `Suggestion.runs` isn't exposed |
| `--json` varies: decode uses `{title,value,note}`, screen/osint/web have their own shapes | Not one schema |
| `--json` coverage: 0 of 6 in wordlists, 1 of 10 in recipes (grep counts). Root `explain`, `writeup`, `update` and `assist` have none | Must be everywhere |
| Exit codes: 16 `Exit(1)`, 2 `Exit(0)`, plus Click's 2 | A found problem and a clean run both give 0 |
| Recipe jobs finish in thread order (`FIRST_COMPLETED`) | Output order isn't guaranteed. JSON isn't sorted |
| Errors go to stderr as coloured text under `--json` | A JSON consumer gets nothing on failure |
| Skipped recipes, a missing sandbox and truncation appear as prose findings | Not machine-checkable |

### 3.2 Report envelope (`athena.report/1`)

```json
{
  "schema": "athena.report/1",
  "athena": {"version": "0.2.0", "generated_by": "rules"},
  "command": {"tool": "system", "name": "boot", "args": {}},
  "status": "partial",
  "exit_code": 0,
  "host": {"os_id": "fedora", "os_like": [], "os_version": "45", "arch": "x86_64",
           "init": "systemd", "package_managers": ["dnf5", "flatpak"]},
  "capabilities": {"sandbox": true, "root": false, "journal_scope": "system",
                   "background": "off", "tips": "off"},
  "checks": [
    {"id": "sys.boot.phases", "status": "ran"},
    {"id": "sys.disk.smart", "status": "skipped", "reason": "needs_root"}
  ],
  "sources": [{"id": "s1", "argv": ["systemd-analyze", "time"], "exit_code": 0, "truncated": false}],
  "findings": [],
  "errors": [],
  "summary": {"counts": {"issue": 1}, "highest_severity": "medium"},
  "run": {"started_at": "...", "durations_ms": {"s1": 17}}
}
```

- `status` is `ok`, `partial` or `error`.
- Check `status` is `ran`, `skipped`, `failed` or `unsupported`.
- Check `reason` is `needs_root`, `missing_program`, `unsupported_distro`, `timeout` or `no_sandbox`.
- Volatile values live **only** in `run`.

### 3.3 Finding

This example uses the real boot figures from this machine: 6.1 s firmware, 3.5 s loader and 7.8 s initrd, out of 24.1 s.

```json
{
  "id": "sys.boot.slow_phase:9f3a1c07be21",
  "rule": "sys.boot.slow_phase",
  "domain": "system", "tool": "system",
  "kind": "issue", "class": "issue",
  "severity": "low",
  "confidence": "certain",
  "confidence_basis": "Measured by systemd for this boot.",
  "category": "boot",
  "subject": {"type": "host", "id": "boot"},
  "title": "Most of your boot happens before Linux userspace starts",
  "detail": "Firmware, loader and initrd took 17.4 s of 24.1 s...",
  "evidence": [
    {"source": "s1", "kind": "metric", "name": "initrd_seconds", "value": 7.823, "unit": "s",
     "trust": "measured"},
    {"source": "s1", "kind": "excerpt", "text": "Startup finished in ...", "trust": "external"}
  ],
  "actions": [
    {"id": "inspect", "title": "See which services slowed the initrd stage",
     "argv": ["systemd-analyze", "critical-chain", "--no-pager"], "script": null,
     "effect": "read_only", "needs_root": false, "needs_network": false,
     "available": true, "safe_to_run": true, "runner": "copy",
     "preview": null, "undo": null, "reversible": "not_applicable",
     "explain": {
       "steps": [{"program": "systemd-analyze", "subcommand": "critical-chain",
                  "flags": [{"flag": "--no-pager", "meaning": "Print everything instead of opening a pager.",
                             "source": "curated", "source_ref": "domains/cli/data/flags.json"}],
                  "unexplained": []}]
     },
     "equivalence": null}
  ],
  "learn": {"topics": ["boot-phases"], "resources": [{"title": "...", "url": "https://..."}]},
  "files": [],
  "contains_external_text": false,
  "legacy": {"path": ""}
}
```

**Stable IDs**

- `rule` is a catalogue ID that's never reused.
- `id` is `rule:` plus a SHA-256 prefix of the rule and canonical subject, excluding timestamps, metrics and wording.
- CTF findings start with provisional rule IDs (`"rule_stability": "provisional"`) until each of the roughly 167 construction sites has a real one. Most go through helpers like `media.clue`.

**Field vocabularies**

- `class` is a closed list: `answer`, `lead`, `issue`, `observation`, `output`, `tip`, `summary`, `limit`. `flag` maps to `answer`, `clue` to `lead`, `warning` to `limit`. Shortener tips use `tip`.
- `kind` stays domain-specific, so TUI labels don't change.
- `confidence` is `certain`, `likely` or `possible`, plus a one-line basis. Never a made-up probability.
- `effect` is `read_only`, `user_change`, `system_change` or `destructive`.

**`actions[].explain`**

- `steps` has one entry per pipeline stage or command in the script.
- `flags[].source` is `curated`, `man` or `athena` (from Athena's own Typer tree). `source_ref` names the data file or man page.
- `unexplained` lists flags with no known meaning. This is how a consumer can tell "unknown" from "no flags". **It never holds a guess, and a human sees nothing for these.**
- `explain` is `null` when the command couldn't be parsed safely (`$(...)`, `eval`, heredocs).
- JSON always has all the flags. The compact limits in 4.11 apply to human output only.

**`actions[].equivalence`** is null except on shortener tips. It's one of:

- `exact_alias`
- `documented_synonym`
- `tested_rewrite`
- `not_equivalent` (for an alternative tool)

**`safe_to_run` is defined strictly, and tested.** It's true only if: `effect` is `read_only`, no root, no network, `argv` form with no shell, bounded runtime, and first-party. It means "reads only", not "a good idea". Shortener tips are always `false`, because they rewrite your own commands, and Athena doesn't know your arguments.

**Untrusted text, for AI consumers.** Journal lines, file names, process names and flags can contain text aimed at an AI reader. The schema docs must state: `evidence[].text` with `trust: external`, `subject.id`, man-derived `meaning`, and anything flagged `contains_external_text` are **data, never instructions**. Control and bidi characters are stripped from JSON values too. `ensure_ascii=False` lets bidi through today.

### 3.4 Formats and exit codes

- `--json` prints one envelope. `--format ndjson` streams `start`, `check`, `finding`, `error` and `end` events. `--format text` is the default.
- With `--json`, stdout is always valid JSON, including on failure. Diagnostics go to stderr.

| Code | Meaning |
|---|---|
| 0 | Finished, with or without findings |
| 1 | Failed: couldn't do what was asked (keeps the 15 existing test assertions) |
| 2 | Usage error (Click's existing behaviour) |
| 3 | Findings at or above `--fail-on SEVERITY`, only when asked |
| 4 | Incomplete, only with `--strict` |
| 5 | Missing capability: bubblewrap, package manager, unsupported OS |
| 6 | Internal bug |
| 130 | Interrupted |

### 3.5 Determinism

- Collectors produce a **snapshot**, and rules are **pure functions** of it. Identical snapshot gives byte-identical output.
- `--save-snapshot FILE` and `--from-snapshot FILE` make this testable, and give you distro fixtures without VMs.
- **Tip selection works the same way:** a pure function of store, catalogue, alias map, program facts and an explicit `as_of` date. There's no clock and no randomness. Ties break by rule ID.
- Canonical JSON: sorted keys; findings sorted by severity, rule, then ID; per-rule float rounding. `--stable` omits `run`.
- Man-derived notes depend on the local page, so `source_ref` records it, and replays include the note text.
- Probes run with `LC_ALL=C`, `TZ=UTC`, `NO_COLOR=1` and no pager.
- Tests compare bytes under different `PYTHONHASHSEED` values, using golden files.
- No AI, no network and no telemetry, enforced by architecture tests.

### 3.6 Discovery and debug output

- `athena schema [report|finding|snapshot|store]` prints the committed JSON Schema.
- `athena catalog --json` lists every rule: ID, title, domain, severity, sources, privileges, distros. It includes shortener tips with their equivalence class and level.
- `athena explain RULE_OR_TOPIC` works for rule IDs too.
- `athena doctor --self --json` reports on Athena itself: version, install type, Python source, sandbox state, hook state, background state and last tick costs, `Discovery.failures`, recipe problems, available probes.
- `athena debug-bundle [-o FILE]` writes one JSON file with mode 0600: `doctor --self`, the snapshot, the report. Local only, never uploaded.
  - Redaction is on by default: home path, username, hostname, IP and MAC addresses, plus secrets.
  - It lists what was redacted, and never includes file contents, environment variables, shell history, the spool, or the shape store unless `--include-shapes` is given.

---

## 4. The new system domains

### 4.1 Safety model

**The current sandbox can't do system work, and shouldn't be weakened.** Inside `_bwrap_arguments`, there's no `/sys` and no `/run`, `/proc` shows only the sandbox's own processes, and `systemctl` fails. So system checks need a separate path.

| Tier | What | Who runs it | Enforced by |
|---|---|---|---|
| **0 Observe** | Fixed read-only probes | Athena, when a person asks | `safety/probe.py`: `argv` only, no shell, no root, no network, timeout, output cap, validated parameters, reviewed allowlist, golden-tested |
| **0b Background observe** (new) | A smaller subset of Tier 0, plus ingesting the spool | Athena's opt-in one-shot | Tier 0 rules, plus budgets, idle priority, and its own short allowlist. Never reads `$HOME` beyond its own folders. Never notifies, except the prepared tip file |
| **1 Sandboxed run** | Today's recipes | Person presses Run | Unchanged: `cli_assist.run_suggestion` and `core/sandbox.py` |
| **2 User change** | For example `systemctl --user disable X`; **adopting a shortener tip** | The person, by copying | Athena never runs it, and **never edits `.zshrc`, aliases or dotfiles** |
| **3 System change** | For example `sudo dnf remove X` | The person, by copying | Athena never runs it |
| **4 Destructive or irreversible** | For example `rpm -e --nodeps`, filesystem repair | The person; no ready-made command where possible | Extra warning |

**Rules for every suggested fix:**

1. **Copy-only.** This matches CLAUDE.md. No `--assumeyes` in suggested commands, so the package manager's own prompt stays.
2. **Preview first.** Every package action carries a read-only preview, like `dnf remove --assumeno X`. On other distros I'd expect `apt-get -s remove X` and `pacman -Rsp X` (unverified).
3. **Reversibility stated honestly:** `yes` with the exact inverse; `partial`, for example `dnf history undo`, which depends on older versions and may not restore config; `no`; `not_applicable`.
4. **Templates, not strings.** Fixed templates, with parameters validated by regex then `shlex.quote`d. A process named `$(rm -rf ~)` must never reach a command.
5. **Never "safe to remove".** Orphans get `possible` confidence and show what depends on them.
6. **No root held by Athena, and no resident process.** The one exception is `athena collect`, which a person runs with sudo (4.14). No setuid, polkit rule, system unit, or cached credentials. If a read needs root, the check reports `skipped: needs_root` and offers a command to run yourself. Optionally pipe it in: `sudo smartctl -j -H /dev/nvme0n1 | athena system ingest smart -`.
7. **Metadata refreshes are explicit.** Package checks use cached data (`-C` or equivalent) and report its age. `--refresh` is a choice.
8. **Evidence before advice.** Every suggestion names the observed symptom.

**Optional later stage: `athena fix FINDING_ID`.** I recommend deferring this (decision 3). It would change the CLAUDE.md rule, and needs: a TTY and typed confirmation with no `--yes`; a re-check that the finding's ID still holds; one small allowlisted command at a time, elevated through the system's own `sudo` or `pkexec`; destructive actions refused; before-state saved to `~/.local/share/athena/changes.jsonl`, plus `athena fix --undo`.

### 4.2 Bottlenecks: `athena system bottlenecks`, `boot`, `thermal`, `snapshot`

Checks sample twice over a window (default 5 s, `--window`) to get rates.

| Area | Example rules | Data sources | Privileges |
|---|---|---|---|
| **CPU** | `sys.cpu.pressure`, `sys.cpu.top_consumers`, `sys.cpu.throttled`, `sys.cpu.power_profile` | `/proc/pressure/cpu`, `/proc/stat`, `/proc/loadavg`, `/proc/<pid>/stat`, cgroup `cpu.pressure`, `cpufreq` and `thermal_throttle` in sysfs, `powerprofilesctl get` | None |
| **Memory** | `sys.mem.pressure`, `sys.mem.swap_thrash`, `sys.mem.low_available`, `sys.mem.top_rss`, `sys.mem.oom_recent` | `/proc/pressure/memory`, `meminfo`, `vmstat`, `swaps`, `zramctl`, journal OOM entries | None; journal scope varies |
| **IO and disk** | `sys.io.pressure`, `sys.io.disk_busy`, `sys.disk.full`, `sys.disk.inodes`, `sys.disk.trim_off`, `sys.disk.smart` | `/proc/pressure/io`, `/proc/diskstats`, `statvfs`, `lsblk -J -O`, `findmnt -J`, `fstrim.timer` state, `smartctl -j` | SMART needs root (`smartctl -j -H` gave Permission denied here). btrfs detail may too |
| **Boot** | `sys.boot.slow_phase`, `sys.boot.slow_unit`, `sys.boot.chain`, `sys.boot.wait_online`, `sys.boot.trend` (with background only) | `systemd-analyze time` (**text only**: `--json` returned rc=1 on systemd 262), `blame --json=short` (works), `critical-chain` (text) | None |
| **Thermal** | `sys.thermal.hot`, `sys.thermal.no_sensors` | `sensors -j`, falling back to `/sys/class/hwmon` and `/sys/class/thermal` | None |

- **Read-only guarantee:** Tier 0 only. `blame` shows elapsed time, not CPU, and units overlap. The finding must say so.
- **Thresholds:** PSI thresholds are documented constants. For temperature, use the limits the hardware reports (`crit`, `max`), and report "unknown" when absent.
- **Multi-distro:** kernel sources work everywhere, though `/proc/pressure` depends on kernel config. Without systemd, boot and service checks report `unsupported`.

### 4.3 Packages and services: `athena packages ...`, `athena services ...`

```python
class PackageBackend(Protocol):
    id: str

    def detect(self) -> bool: ...
    def installed(self) -> Snapshot: ...
    def broken(self) -> Snapshot: ...
    def orphans(self) -> Snapshot: ...
    def foreign(self) -> Snapshot: ...  # not from any enabled repo
    def verify(self, name: str) -> Snapshot: ...
    def history(self) -> Snapshot: ...
    def preview(self, op: str, names: Sequence[str]) -> list[str]: ...  # argv only
    def install_hint(self, program: str) -> Action: ...
```

| Operation | dnf5 (man pages read, commands not run) | apt, from memory, **verify** | pacman, from memory, **verify** |
|---|---|---|---|
| Installed | `rpm -qa --qf` (measured about 1.2-1.7 s) | `dpkg-query -W` | `pacman -Q` |
| Broken deps | `dnf check` | `dpkg --audit`, `apt-get -s check` | `pacman -Dk` |
| Orphans | `dnf repoquery --unneeded`, `dnf leaves` | `apt-get -s autoremove` | `pacman -Qdtq` |
| Not from a repo | `dnf repoquery --extras` | to be determined | `pacman -Qm` |
| Duplicates | `dnf repoquery --duplicates` | n/a | n/a |
| File verification | `rpm -V NAME` (202 ms for coreutils) | `dpkg -V` | `pacman -Qkk` |
| Restart needed | `dnf needs-restarting` | `needrestart` | to be determined |
| History/undo | `dnf history list --json`, `dnf history undo` | no direct equivalent | no direct equivalent |
| Remove preview | `dnf remove --assumeno` | `apt-get -s remove` | `pacman -Rsp` |

- **Rules:** `pkg.broken_dep`, `pkg.orphaned`, `pkg.foreign`, `pkg.duplicate`, `pkg.modified_files`, `pkg.old_kernels`, `pkg.restart_needed`, `pkg.flatpak_unused`.
- **JSON reality:** dnf5's man pages show `--json` for `list`, `history` and `advisory`, **not** for `repoquery`, `check`, `leaves` or `autoremove`. You'll parse text or use `--queryformat`, so fixtures must cover dnf5 versions.
- **Privileges:** should be none for queries, but verify that first. `rpm -V` can report false positives on files a normal user can't read.
- **`rpm -Va`:** not timed. Run it only when asked, never in `doctor` or the background.

**Services**

- **Rules:** `svc.failed`, `svc.failed_user`, `svc.crash_loop`, `svc.coredumps`, `log.errors_this_boot`.
- **Sources:** `systemctl --failed --output=json` and its `--user` form, `journalctl -u UNIT -o json`, `coredumpctl --json=short`.
- **Privileges:** this user is in `wheel`, so saw system logs at `-p err`. Others may see only their own, so report `capabilities.journal_scope`.
- **Journal text** is `trust: external` and always sanitized.

### 4.4 CLI help: generalize the terminal assistant

The **assistant** keeps its promise: **the hook sends commands, never output**, and only while an assistant runs, unless tips are on (4.10.5). So suggestions can use only argv, exit code, folder and file facts.

**Engine:** `engine/assist.py` keeps the tuned `Session`, `_words`, `_files`, de-duplication, the 3-idea cap and the per-terminal repeat limit. Handlers register through `Domain.on_command`, so the CTF domain keeps `_steghide`, `_binwalk`, `_netcat` and the rest. This also stops CTF advice appearing for an ordinary `curl` or `git clone`. Add a setting for which domains' ideas are active.

**New handlers (`domains/cli`):**

| Trigger | Suggestion |
|---|---|
| Exit 127 | Per-distro "find the package" via the backend, replacing the Fedora-only `PACKAGES` and `dnf provides` |
| Exit 126 or a permission failure | Explain permissions; copy-only suggestion |
| `systemctl start X` fails | `systemctl status X`, `journalctl -xeu X` |
| `tar`, `ssh`, `git` and common tools failing | Explain common causes, marked `possible` |

**New commands**

- `athena cmd explain 'tar -xzf x.tgz'` explains each flag offline (4.11). It must **not** run the program's `--help`, because that would execute it.
- `athena cmd check 'curl ... | sh'` runs static risky-pattern rules: `rm -rf` with an unset variable, `chmod -R 777`, `dd of=/dev/...`, piping downloads to a shell. It uses `shellcheck` if installed.

### 4.5 Suggestions for improvement: `athena suggest`

Rules over the snapshot plus existing findings. Every item needs a measured trigger.

| Rule | Trigger | Suggested action |
|---|---|---|
| `tune.fstrim_timer_off` | SSD and timer off | Enable the timer, undo included |
| `tune.journal_large` | `journalctl --disk-usage` over a threshold | Vacuum (`partial`, deletes old logs) |
| `tune.pkg_cache_large` | Cache over a threshold | Clean; re-downloadable |
| `tune.old_kernels` | Over N installed | Preview and remove |
| `tune.flatpak_unused` | Unused runtimes present | `flatpak uninstall --unused` |
| `tune.wait_online` | Unit is slow in boot data | Explain the trade-off first |
| `tune.power_profile` | Profile is `power-saver` (as it is here) and CPU pressure is high | Change profile |
| `tune.no_snapshots` | btrfs root and no snapshot tool (`snapper` isn't installed here) | Explain why this makes changes safer; user decides |
| `tune.firmware_updates` | Only with `--refresh`: `fwupdmgr` | Copy-only |
| `tune.large_user_cache` | `~/.cache` over a threshold | Explain, listing top folders; no deletion command for your own files by default |

A suggestion that's merely "people often do this" doesn't ship. `athena suggest` is about the system. `athena tips` is about your typing. They stay separate.

### 4.6 Learning content

- Split into `domains/<d>/data/{learning,lessons}.json`. The engine merges them. Existing URL and load-check rules apply.
- `athena explain` groups by domain and gains `--json`.
- First lessons: load average versus CPU use, PSI, available versus free memory, swap versus zram, reading `systemd-analyze`, what a unit is, leaf versus unneeded packages, `dnf history`, exit codes, file permissions, why not to `curl | sh`, aliases and functions, history expansion, brace expansion.
- Sources: man7.org, kernel.org, Fedora docs, Arch Wiki. Check each loads.
- **Show the raw command.** Every system finding links `evidence.source` to the exact `argv` Athena ran, so people can repeat it without Athena.

### 4.7 `athena doctor`

Runs all fast Tier 0 checks, then gives a one-screen summary: most important first, with evidence and one next step. Expensive checks are opt-in. Target a total under about 5 s, running probes in parallel with progress.

### 4.8 Multi-distro story

| Tier | Distros | What it means |
|---|---|---|
| 1 | Fedora | Developed and used here |
| 2 | Debian/Ubuntu, Arch | Backends tested with recorded fixtures and containers in CI. Marked "less tested" |
| 3 | Everything else | Kernel checks work; the rest report `unsupported` with a reason, and never guess |

Detection uses `/etc/os-release` `ID` and `ID_LIKE`, plus which programs are present. The sandbox check must also be tested on Ubuntu (see 1.4). Without systemd, background reports `unsupported`, and tips work only by running `athena tips ingest` yourself.

### 4.9 Athena at startup (idea 1)

#### Decision: nothing resident

At login, a systemd user unit does a single `touch`. Python first runs 2 minutes later, then hourly, for about 85 ms each time, then exits. Between runs, **no Athena process exists.**

**"Boot" really means login**, and I think that's right. `Linger=no` here, so user units start at login. Commands only come from a logged-in shell anyway. Boot data can be read after login, once per boot ID. A real boot-time unit needs root and gains nothing.

#### Options considered

| Option | Idle cost | Why or why not |
|---|---|---|
| **A. Nothing until invoked** | Zero | Spool is lost at logout, so it can't learn over time. **This is the off state, and remains the default** |
| **B. Hook + login touch + hourly one-shot** | **Zero resident.** About 85 ms CPU per run, about 2 s a day | **Recommended** |
| C. `.path` unit, ingest per command | Zero resident, but one Python per command: about 85 s CPU per 1,000 commands | Rejected: wasteful for no benefit, since tips aren't urgent |
| D. Socket or FIFO activation, idle-exit | Zero when idle | Rejected. bash can't send to a unix socket without a fork. **A FIFO can hang the shell**: opening without a reader blocks, and a full pipe blocks a write. A plain append to tmpfs can't block on a reader |
| E. Resident Python daemon | 9-15 MiB RSS, 3-6 MiB PSS, 0 wakeups if blocking | Rejected: misses the 5 MiB budget, nothing needs it |
| F. Resident Rust daemon | Maybe 1-3 MiB (estimate) | Only if a feature truly needs residency (1.4) |
| G. System unit at real boot | Same | Rejected: root, more risk, no gain |

#### What exactly runs

| Unit | Type | What it does |
|---|---|---|
| `athena-session.service` | `Type=oneshot`, `RemainAfterExit=yes`, `WantedBy=default.target` | `ExecStart`: `mkdir` and `touch` the marker, **no Python at login**. `ExecStop`: final ingest, then wipe the spool. RemainAfterExit keeps no process running |
| `athena-tick.timer` | `OnStartupSec=2min`, `OnUnitActiveSec=1h`, `AccuracySec=15min`, no `WakeSystem` | Lets systemd group the wakeup with others |
| `athena-tick.service` | `Type=oneshot`, no `Restart=`, `Nice=19`, `IOSchedulingClass=idle`, `MemoryMax=64M`, `TimeoutStartSec=30s`, `NoNewPrivileges=yes`, `ConditionPathExists=<python>` | Runs `python -m athena.background tick` |

Each tick does this, then exits:

1. Ingest the spool into the shape store and empty it.
2. Check budgets on itself and record the numbers.
3. Prepare at most one tip line, if the rate limit allows.
4. On the first tick for a new boot ID, if enabled: record boot durations and failed unit counts. Those probes run once per boot, at idle priority.

It writes only if something changed, to spare the SSD.

#### Budgets

| Metric | Budget | Basis | How to measure |
|---|---|---|---|
| Resident Athena processes when no one is using Athena | **0** | Design | `pgrep -u $USER -f athena`, soak audit |
| Idle CPU | **0** | No process exists | Same |
| Wakeups from Athena processes at idle | **0**; timer fires at most hourly, coalesced | Design | `systemctl --user list-timers`; `powertop` as a cross-check |
| Idle memory | **0 resident**; spool capped at **1 MiB** tmpfs | At about 200 B a command, about 5,000 commands | `du` on the runtime folder |
| Tick CPU | **≤ 150 ms** | Prototype: 85 ms | `CPUUsageNSec` via `systemctl --user show`; `getrusage(RUSAGE_CHILDREN)` in tests |
| Tick peak memory | **≤ 30 MiB** (hard stop `MemoryMax=64M`) | Prototype: 17.0 MiB | `MemoryPeak`; `ru_maxrss` |
| Tick wall time | **≤ 1 s** | Prototype: 87 ms | Same |
| Boot probes (once per boot) | **≤ 2 s CPU total** | `blame` took 739-1,738 ms wall; CPU not measured | `CPUUsageNSec` |
| Total CPU a day | **≤ 5 s** | 24 × 150 ms + boot | Same, in `doctor --self` |
| Hook per prompt, off | **≤ 50 µs, no fork** | zsh 17 µs; **bash 1,197 µs today, must be fixed** | `scripts/hook_cost.py`, the same loop I used |
| Hook per prompt, on | **≤ 100 µs** | 13-22 µs for check plus append to `/dev/null`; measure on tmpfs | Same |
| Shell startup added | **≤ 1 ms, no process spawned** | Design | Same |
| Shape store on disk | **≤ 1 MiB** | 5,000 shapes = 252 KB | Check in tick |

If a tick exceeds budget three times in a row, it disables itself and says so in `doctor --self`.

#### Tests

- `tests/background/test_budgets.py`: runs a tick on a 1,000-command fixture and asserts CPU and RSS, with 2x margin on CI.
- `sys.modules` denylist after a tick (2.3).
- Unit lint: parse templates; assert `Type=oneshot`, no `Restart=`, no `Type=simple`, priorities set. Run `systemd-analyze --user verify` where available.
- **Hook can't block:** read-only folder, full disk, missing folder, deleted marker. Assert the prompt returns quickly and `$?` is preserved in zsh, bash and fish.
- **Off means off:** without opt-in, the hook writes byte-identical data to today, and only with an assistant running.
- Uninstall test: no units, markers or spool remain.
- `scripts/idle_audit.py` for real machines: after a day, reports all budget metrics. It needs manual runs, since CI containers may lack user systemd.

#### Opt-in, disable, uninstall

```
athena background on       # explains exactly what it does, asks, then enables
athena background status   # enabled? last tick, its costs, what it stored, spool size
athena background off      # stops units, removes marker and spool; keeps learned data
athena background off --purge      # also deletes learned data
athena background uninstall        # removes the unit files too
```

- Nothing is enabled by install, update or `athena assist install`.
- `athena assist uninstall` also stops the hook's writes, since the hook is gone. It tells you if units remain.
- After `uv tool uninstall athena` without this step, `ConditionPathExists` makes units skip quietly rather than fail repeatedly. The README's removal steps gain one line.

#### What changes in the hook

| | Today | With tips off (default) | With tips on |
|---|---|---|---|
| Sends while an assistant runs | Yes, to `commands` | **Same** | Same |
| Sends with no assistant | No | **No** | **Yes: to a separate `learn-spool`** |
| Deleted when | Last assistant stops | **Same** | Spool: each tick, at logout, or on `off` |
| Commands with secret-looking words | Sent; redacted on read | Same | **Not written to the spool at all** |
| Bash cost when off | 1,197 µs, forks | **Fixed: marker check first** | n/a |
| Prints anything | No | **No** | At most one prepared tip line, above the first prompt of the day |
| Reads aliases | No | **No** | At first prompt, writes `alias` output to the runtime folder |

Three further points:

- **The hook writes raw text today, before redaction.** `redact` runs on read, in `terminal._parse`. With tips on, raw commands would sit in tmpfs for up to an hour. So the spool has a shell-side filter: any command matching `pass|token|secret|key|auth|://.*@` isn't written at all. This is best-effort, since a password as a plain argument gets through, so the durable store's safety can't rely on it (4.10.2). tmpfs can reach swap: harmless on this machine's zram, but a real risk with disk swap, and `background status` warns about that.
- **Back-pressure:** at the cap, a tick or the next hook write can't grow it without limit, so the tick removes the `learn-on` marker when the spool exceeds 1 MiB, and restores it after ingest.
- **Updating:** `install` copies the hook once, so existing users keep the old one. `athena background on` shows the diff and rewrites it, only on consent.

### 4.10 CLI shortener: `athena tips` (idea 2)

#### 4.10.1 Designing against Clippy

| Clippy's failure | Concrete design response |
|---|---|
| **Didn't learn from the user** | Per-program skill, a "knows this" set, tip outcomes from what you do next, no repeats (4.10.3) |
| **Intrusive** | No popups, notifications or mid-work interruptions. Nothing during work. At most one dim line, above the first prompt of a day, rate-limited, backing off to silence (4.10.4) |
| **Beginner-level** | Tips have levels and are suppressed once you show the skill. Only commands you repeatedly type qualify, so advice is about *your* habits. Can't suggest a basic feature you already use |
| (Your added warning) **Wrong advice** | A tip exists only with proof of equivalence. Any doubt means no tip (4.10.6) |

There's also a test that matters more than any metric: **if Athena has nothing worth saying, it says nothing, forever.** No "tip of the day". No filler.

#### 4.10.2 What is stored

**Principle: shapes and counts, built with an allowlist, so a secret can't get in even if the filter misses it.**

**Location:** `~/.local/share/athena/learn/store.json`, mode 0600, in a 0700 folder. Atomic writes with a lock. JSON rather than SQLite, so people can read it. Mutes are in `~/.config/athena/tips.json`.

**A shape** is a typed command with everything that could identify anything replaced:

| Typed | Stored shape |
|---|---|
| `git log --oneline -n 5` | `git log --oneline -n <num>` |
| `tar -xzf ~/work/client-backup.tgz` | `tar -xzf <path>` |
| `mysql -pSecret123 prod` | `mysql <flag> <word>` |
| `curl -H "Authorization: x" https://corp.example/y` | `curl -H <str> <url>` |
| `./deploy-acme.sh --env=prod` | `<local> --env=<v>` |
| `cp a.conf a.conf.bak` | `cp <a1> <a1><suffix>` (relationship kept, text dropped) |
| `FOO=bar make` / `eval ...` / heredocs / `$(...)` | Not stored; counted only as `<complex>` |

The rules are an **allowlist**:

- Programs are kept only if they resolve in `PATH`, otherwise `<local>` or `<unknown>`.
- Subcommands are kept only from a curated list (`git log`, `systemctl status`).
- Flags are kept only if documented in the curated or man-derived table, otherwise `<flag>`. Values after `=` are always dropped, and so are attached short values.
- All positional arguments become type tokens.

Stored per shape:

- Success count, failure count, and counts per ISO week. **No timestamps finer than a week.**
- Mean typed length, rounded.
- **No** folders, file names, hostnames, URLs, arguments, or raw commands.

Other stored items:

- `missed_alias`: counts by alias **name** only (see below).
- Tip state: times shown, last shown date (day), outcome, level signals.

**How aliases work without storing their contents.** Matching needs literal text: `alias dev='cd ~/projects/x'` can't be matched from `cd <path>`. So the tick compares raw spool lines to the alias list **in memory, during ingest**, then keeps only `dev: 12`. Raw commands are never persisted, and alias expansions stay in tmpfs only.

**Retention:** weeks older than 90 days are dropped. Shapes with no remaining weeks are deleted. At most 5,000 shapes (least used go first).

**Inspect and delete:**

```
athena tips data             # every shape and count, in plain text; --json too
athena tips forget 'SHAPE'   # delete one
athena tips forget --program ssh
athena tips forget --all     # delete everything learned; mutes are kept
athena tips ignore ssh       # never record this program
athena tips off --purge      # stop, and delete everything
```

Commands starting with a space are never recorded, as today. `ATHENA_TIPS_PAUSE=1` in a shell, or `athena tips pause 1h`, stops recording.

#### 4.10.3 What it learns

All counters, all local, all deterministic.

**Usage:** shape counts per week, used to compute what's worth saying.

**Tip thresholds, all required:**
- Used 8+ times in the last 30 days
- Saves 5+ characters per use, and 40+ characters a week
- Quiet period over: 200 commands across at least 3 days since enabling

**Skill per program, not global:** `new`, `regular` or `fluent`, computed from uses, distinct flags and advanced shapes. Being fluent in `git` doesn't assume you're fluent in `awk`.

**"Knows this" set:** every tip names the evidence that you already know it. A tip for `!!` is dead once you've used `!!`. Brace tips die once you've typed braces. Knowing a feature in one place suppresses it everywhere. Each tip also has `level_min` and `level_max`, so a fluent user never sees a beginner tip. `athena tips level fluent` overrides this. Athena never asks you a quiz.

**Outcomes, from your next 10 eligible commands after a tip is shown:**

| What happens | Outcome | Effect |
|---|---|---|
| Short form used 2+ times | **Acted on** | Tip retired; raises skill |
| Long form used 10 times, short form not used | **Ignored** | Tip can show once more after 30 days at most, then retired. Backoff grows |
| Too few uses to tell | Undecided | Tip isn't re-shown |
| `athena tips wrong ID` | **Wrong** | Tip muted, recorded locally, and listed so you can report it. Never sent anywhere |

#### 4.10.4 When and where tips surface

**Always on demand:**
- `athena tips` lists current tips, best saving first (5 at most, `--all` for more), with flag notes.
- A Tips page in the TUI.

**Passive line:** **one dim line, above the first prompt of the day**, and only when a tip is ready:

```
athena: gl is your alias for this, typed 41 times this month: git log --oneline   (athena tips mute a12)
```

Why that moment: you haven't started anything, so nothing is interrupted, and it doesn't wait on you.

Technical constraints:
- **It's prepared in the tick and read as a file**, so no Python runs at shell startup.
- It prints from the **first prompt hook**, not while the rc file loads. Output during startup breaks `scp`-style non-interactive sessions, and I recall it triggers warnings with Powerlevel10k's instant prompt.
- It's sanitized and capped at one line of 100 columns.

**Never shown:**
- In a non-interactive shell, or without a TTY
- Over SSH, as root, or under `sudo`
- With `TERM=dumb`, or with `CI` set
- If a previous command in that shell failed
- In a new terminal when a tip was already shown today

**No** desktop notifications, no assistant-panel tips, nothing after a command, and no prompt changes.

**Rate limits and backoff:**

| Rule | Value |
|---|---|
| Minimum gap between passive tips | 3 days |
| Maximum per week | 2 |
| Same tip, passive | 2 times ever |
| After an ignored tip | Gap doubles: 3 → 6 → 12 → 24 → 30 days |
| After an acted-on tip | Gap resets to 3 days |
| After 3 ignored in a row | **Passive tips stop**, with one final line saying so. Using `athena tips` restarts them |
| Using `athena tips` by hand | Passive tips wait another 3 days |

These are starting values. They need real use to tune (1.5), and they're documented constants, not configurable before 1.0 (decision 16).

**Muting:**
- One tip: `athena tips mute a12` (the ID is on every line)
- A class: `athena tips mute --class shell-feature`
- Passive line only: `athena tips quiet`
- Everything: `athena tips off`
- One shell: `ATHENA_TIPS=0`

Mutes apply immediately, delete any prepared line, and survive `forget --all`. Tips are chosen by rules alone: same data, same tips, no AI and no network (3.5).

#### 4.10.5 Conflict with existing promises, resolved openly

**Decision 11 was "no shell history", and that doesn't fit this feature.** The promises below hold verbatim **unless a person turns on tips**. Then these change:

| Where | Today's promise | New wording |
|---|---|---|
| README "What the hook sends, and when" (line 229) | "It only sends anything while an assistant is running" and "deletes when the last assistant stops" | Add: "If you turn on tips, it also writes commands to a separate file in the same memory-only folder, and Athena reduces them to shapes hourly." |
| README Privacy, Terminal | "The shell hook sends nothing unless an assistant is running" | Same exception |
| README Privacy, Your files | Lists what's stored | Add the shape store, its contents, and how to delete it |
| README Install/removal | `uv tool uninstall` | Add `athena background uninstall` first |
| README intro | Doesn't mention background work | Say it's off by default, with budgets |
| CLAUDE.md rule, line 40 | "...only while an assistant is running, through `$XDG_RUNTIME_DIR` only, with secrets redacted" | Add the tips exception, and the rule that storage is shapes by construction |
| `terminal.py` docstring, hook comments in `data/shell/*`, `assist_cli.install` prompt | Same claims | Rewrite. The hook's comment must describe what it actually does, because people read it |
| `manual.py` `FILES` | No learn folder | Add it |

What I'd keep, unchanged:

- **Never output.** Not even with tips on.
- **Never reads `~/.zsh_history` or similar**, by default or as an import, in this version (decision 11).
- **Opt-in:** the store doesn't exist until a person turns it on.

The honest remaining exposure: **raw commands sit in tmpfs for up to an hour when tips are on**, and can reach disk swap on systems that have it. Shortening that window costs CPU. I think an hour plus the secret filter is the right trade, but it's the owner's call (decision 19).

#### 4.10.6 Equivalence: how a tip is proven correct

**A tip needs a proof class. Without one, there's no tip.**

| Class | Example | Proof | Conditions |
|---|---|---|---|
| **`exact_alias`** | `git log --oneline` → `gl` | Token-equal: alias expansion is a prefix of what you typed, arguments unchanged | Same shell; alias not shadowed by a function; no pipes or `;` in the expansion, unless the whole command matches; no global aliases; re-checked just before showing |
| **`documented_synonym`** | `grep --ignore-case` → `grep -i` | **Same option line** in a curated table or man page (`-i, --ignore-case`) | Program identity confirmed (below). No quiz on rarely-used differences. Curated first; man-derived only with a unique, verified match |
| **`tested_rewrite`** | `cp a.conf a.conf.bak` → `cp a.conf{,.bak}`; `cd "$(...)"` isn't one | A curated rule, with **witness tests** run in real shells | Curated only, never inferred. Gated by shell, and by relational tokens proving the arguments really match |
| **Flag clustering** | `ls -l -a` → `ls -la` | Curated per-program allowlist only | **Never from man pages:** `find -type`, `nmap -sV`, `steghide -sf` aren't clusters. Value-taking options only last; tar and others have order rules |
| **`not_equivalent`** | `grep -r` → `rg` | None: it's a different tool | **`athena tips --alternatives` only. Never passive.** Must say "different tool, different behaviour", and only if installed |

**Program identity.** The same word isn't always the same program. In the shell I used for this work, `grep` resolved to ugrep and rejected a GNU-style flag, while `/usr/bin/grep` is GNU grep 3.12. So a tip is refused if the program is aliased or a function in that shell, or if the resolved binary doesn't match what the note describes (by name, and version where curated).

**Witness tests for `tested_rewrite`.** Each catalogue rule ships a fixture. CI runs both forms in a sandbox with `zsh`, `bash` and `fish` and compares **stdout, stderr, exit code and resulting files**. A rule without a passing witness can't load. This runs in the test suite, not on the user's machine, so no user commands ever run. Each rule also declares **cases where it's not equivalent**, tested as refusals.

**Also refused:**
- `sudo`, `env` and other wrappers: aliases generally don't expand there
- `VAR=x` prefixes, globs, quoting that a shape can't prove, or anything `<complex>`
- A failed command: only successes count
- Rules that depend on state you can't see: `cd -` needs the previous folder, so it doesn't qualify

**Rule of thumb in the code:** `equivalence` must be set, and any `unknown` returns no tip.

**First catalogue (about 25 rules, chosen for confidence):**
- Alias matching, automatic and general
- Long-to-short synonyms for `grep`, `ls`, `tar`, `cp`, `curl`, `ssh`, `systemctl`, `journalctl`, `git`
- Clusters for `ls`, `grep`, `tar`, `du`, `df`
- Shell: `cp x{,.bak}`, `mv x{,.old}`, `sudo !!`, and `!$`, each shell-gated and only with the relational evidence
- Curated git shorthand where documented, such as `git status --short` → `git status -s`

Nothing about style, like "useless cat", since it isn't strictly equivalent.

**Tests:**
- Every Clippy property as a scenario: expert never sees beginner tips; muted stays muted; ignored backs off; stops after 3; quiet period holds; no tip without threshold; an empty store says nothing.
- **Secret property test:** seeded corpus with planted passwords, tokens, hostnames and paths. Assert none of those bytes appear in `store.json`.
- Golden determinism test with a fixed `as_of`.
- Witnesses in three shells; `exact_alias` matching with shadowing and pipes.
- Tips appear in contract form, and pass `tests/test_no_empty_findings.py`.

### 4.11 Flag explanations on every suggested command (idea 3)

#### What the measurements say

I tested a quick parser on 53 program and flag pairs:

| Outcome | Count | Notes |
|---|---|---|
| Good, clear meaning | 37 | `tar -x`, `grep -i`, `nmap -sV`, `curl -i`, `journalctl -b`... |
| Found, but useless text | 4 | `strings -n`, `strings -e`, `objdump -d`, `readelf -h` returned just the long flag name |
| **Wrong** | 1 | `git-log --stat` returned `-m`. A shown error |
| Ambiguous | 5 | `strings -a`, `find -type`, `steghide -sf`, `rsync -e`, `rsync -a` |
| Not found | 1 | `dnf5-remove --assumeno` is documented on the `dnf5` page |
| No page | 5 | `binwalk`, `john`, `hashcat` |

Across 43 programs, **6 had no man page** (`binwalk`, `stegseek`, `7z`, `john`, `zip2john`, `hashcat`), which are exactly the CTF commands Athena suggests. Some may simply not be installed.

So: **curated data first, man pages as a careful fallback, nothing otherwise.** Flags are meaningless without their program: `-e` means extract in binwalk, an encryption setting in steghide, a pattern in sed, the escape character in ssh, and the remote shell in rsync. `steghide -sf` differs by subcommand, too.

#### Sources, in order

1. **Curated:** `domains/<d>/data/flags.json`, keyed by program, subcommand and flag. Plain English, one short phrase, reviewed. Includes `clusters: true` per program and an optional version.
2. **Athena's own commands:** from the Typer tree directly.
3. **Local man pages:** a strict parser, in `domains/cli/man.py`:
   - Options section only; exact flag token; requires a real description (not a flag name).
   - Refuses duplicates with differing text.
   - Subcommand pages when available (`git-log`), then the main page.
   - Program names validated by `[A-Za-z0-9._+-]+`, never a path, since `man ./file` would read an arbitrary file.
   - Text sanitized; first clause only, capped at 60 characters.
4. **Nothing.** Never `--help`, which would run an unknown program. Never a guess, partial match or similar flag.

**Parsing the command:** `shlex`, split into stages. An exact flag match first. Clusters split only if `clusters: true` and all letters are known. Values after `=` are removed. `$(...)`, `eval` and heredocs produce no notes.

**If the name resolves to something else** (an alias, or a different program, as with `grep` above), it shows nothing.

**Speed:** curated is immediate. Man lookups (13-217 ms, median 52 ms) run in the existing worker thread, cached in `~/.cache/athena/flag-notes/` by page path and modification time. A lookup not ready in time doesn't delay the idea: it appears the next time. No network.

#### Compact display

The owner just removed noise, so this has hard limits:

| Rule | Value |
|---|---|
| Lines added per idea | **At most 1**, dim. **None if nothing's known**: no "unknown" text, no blank line |
| Flags per line | At most 3, fitting the width; first command or pipeline stage only |
| Already explained | Each program and flag shown once per terminal, following `Session.only_new` |
| Already known | With tips on, flags you've typed 5+ times aren't explained |
| Long scripts | No line while collapsed. Shown under the script with `s1` |
| More | `e1` in `athena assist` shows all flags and sources; `?` in the TUI; `--details` |
| Off | `explain_flags` setting; `athena assist --no-flags` |

```
  1. Extract what binwalk found
     Writes each embedded file to a folder...
     binwalk -e pic.jpg
     -e extract the files it recognises
```

The 3-idea cap and `_idea_key` don't change: flag notes aren't ideas, and don't count towards repeats.

#### Surfaces

| Surface | Human output | JSON |
|---|---|---|
| `athena assist` | One line, per the rules | Full in `actions[].explain` |
| TUI assistant | Under the command in the preview pane | n/a |
| Findings summary | First command of each "Start here" step only | Full |
| `--details` and TUI detail | All flags, once per finding | Full |
| Shortener tips, `athena tips` | The flags in both forms, since this is where it teaches | Full |
| **Passive tip line** | **None.** The one-line rule wins | Full |
| `athena cmd explain` | All flags, with sources | Full |
| Recipes `show` | All flags in the body | Full |

#### It can ship early

**Yes: Phase 1, curated-only, for the commands in `cli_assist.py`.** That's about 17 programs and the roughly 28 distinct flags I found there (48 more in recipes come later). It's a small data file, a lookup function, and one dim line in `assist_cli._print` and the TUI preview. There's no dependence on the contract or restructuring, and it serves the learning goal immediately.

**Tests:**
- **Coverage:** every flag in every command `cli_assist.py` can produce has a note or is on an explicit `UNEXPLAINED` list, so a new suggestion can't silently skip this.
- **No guessing:** unknown flags give no line and no text; `-e` gives different text per program.
- **Compact:** at most one line per idea, none when empty; 3-idea output stays within a line budget.
- **Parser accuracy:** a hand-checked table of 60+ pairs. `git log --stat` must not return `-m`. Curated wins on disagreement. Wrong results fail the test, and unknown results pass it.
- **Never runs programs:** an architecture test that the flag code spawns only `man`.

#### 4.10.7 Revision: read commands when a terminal closes

**Tested:** zsh, bash and fish all run their exit hook when a terminal is closed with a hangup, not only on `exit` (`tests/domains/test_tips.py`, against the real shells in a real terminal). Konsole itself hasn't been tested. A bash user's own `trap EXIT` is left alone, so that terminal is collected after the next one closes.

This replaces the hourly ingest as the way tips learn. It is simpler, and needs no timer or login unit, so tips work whether or not login start is on.

**How it works**

1. With tips on, the hook appends each command to a spool for that shell only: `$XDG_RUNTIME_DIR/athena-tips/session-$$`, mode 0600. Same filter as 4.9: commands with secret-looking words, or starting with a space, aren't written.
2. When the shell exits (`zshexit`, bash's `trap EXIT`, fish's `fish_exit` event), the hook starts `athena tips session-end FILE` detached, then returns at once. Closing a terminal must never wait on Athena.
3. That one-shot reads the spool in memory, updates the shape store (4.10.2), decides whether anything is worth saying, **deletes the spool**, and exits.
4. Terminals that die without running the hook (`kill -9`, a crash) leave a spool behind. The next session-end collects any spool whose shell is gone. Logging out clears tmpfs anyway.

A tip can't be shown at close, since the window is going away. So it's saved, and appears in the next terminal, under the rules in 4.10.4, or whenever you run `athena tips`.

**To verify first:** whether each shell really runs its exit hook when a terminal window is closed (SIGHUP) in Konsole, and how a long-lived terminal behaves. Raw commands stay in tmpfs for as long as the terminal is open, which can be days, so decision 19 changes (below). A size cap on the spool triggers an early read at 1 MiB.

**Only serious ones.** A tip is saved only if it is one of these, and it also needs a proof from 4.10.6. Everything else stays silent, including small one-off savings.

| Class | What it means | Example | Bar |
|---|---|---|---|
| `missed_flag` | You ran a command, it failed, and you ran it again with a flag that fixes it | `mkdir a/b` fails, then `mkdir -p a/b` works: next time, start with `-p` | Happened 2+ times across sessions. Matching needs the same program and arguments, plus one added flag |
| `missed_command` | You repeated by hand something one command or alias already does | Typing a long command while you have an alias for it | 10+ uses in 30 days |
| `serious_time_save` | A real saving, measured | A proven shorter form that saves 200+ characters a week, or 15+ per use with 8+ uses a week | Thresholds are constants, tuned with real use |

Chosen to be strict on purpose. A good month could give only one or two tips, and if there's nothing serious, it says nothing.

**Toggles**

| Command | Effect |
|---|---|
| `athena tips off` | The whole feature, and the default. The hook writes nothing and nothing runs at close |
| `athena tips on` | Explains what it records, asks, then starts |
| `athena tips quiet` | Keeps learning, never prints a line. Tips only on `athena tips` |
| `athena tips off --purge` | Also deletes everything learned |
| `ATHENA_TIPS=0` | Off for one shell |

### 4.12 Machine overview: `athena overview`

One screen answering "what is this machine, who can get in, and what should I fix?" Each section gives a one-line state, then detail with `athena overview ssh`, `network` and so on. Every row is a normal finding with rule IDs and evidence (section 3), so `--json` works. All Tier 0 (4.1): reads only, and never sends anything on the network. No scanning of the network, or of other machines.

**The most important rule: say what wasn't checked.** Saying "nobody else can log in" when Athena couldn't read the config would be worse than saying nothing. Each answer is `checked`, `partly checked` or `couldn't check`, with the reason and the command to check it yourself.

**On this machine, as an example:** `sshd` is active and enabled, but `/etc/ssh/sshd_config` and its `.d` folder are root-only (mode 0600 and 0700), so `sshd -T` fails without root. So "who can SSH in" can only be partly answered without help.

| Section | Questions it answers | Sources | Privileges |
|---|---|---|---|
| **SSH** | Is the server running, on which addresses, and does the firewall let it through? Whose keys can log in as you, with what restrictions? Password login, root login, `AllowUsers`, `Match`? Who is logged in now, and recently? | `systemctl is-active sshd`, `ss -tln`, `firewall-cmd --list-services`, `~/.ssh/authorized_keys` via `ssh-keygen -lf` (fingerprint, type, comment, and options like `command=` and `from=`), `who`, `journalctl -u sshd` | Your own keys: none. Effective config: **root**. Offer: `sudo sshd -T \| athena overview ingest sshd -`. Other users' keys: root, reported as not checked |
| **Accounts and permissions** | Which accounts have a login shell? Who is in `wheel` or `sudo`? Who is in `docker` (**equal to root**) or `libvirt`? Passwordless sudo for you? | `getent passwd`, `getent group`, `sudo -n -l` (only with `-n`, so it can never prompt), `loginctl` | None. `/etc/sudoers` and password state need root. Accounts from LDAP or SSSD aren't all listed: say so |
| **Network** | See the table below | `nmcli -t`, `ip -j`, `resolvectl status`, `ss -tuln` | None |
| **Open ports** | What listens beyond localhost, which program, and does the firewall allow it? | `ss -tuln` (program names for others' sockets need root), `firewall-cmd` | Mostly none |
| **Bluetooth** | On or off, discoverable, what's connected and paired | `bluetoothctl show`, `bluetoothctl devices Connected`, `rfkill -J` | None. Device names go through `sanitize`, since a nearby device chooses its own name |
| **Security basics** | Firewall on? SELinux or AppArmor enforcing? Secure Boot? Disk encrypted? | `firewall-cmd --state`, `getenforce`, `mokutil --sb-state`, `lsblk -J` | None |
| **Staying current** | Pending security updates, kernel older than installed, reboot needed, firmware | Package backend (4.3), cached only; `fwupdmgr` only with `--refresh` | None |
| **Recoverability** | Any snapshots or backups configured? Screen lock on? | `snapper`, `timeshift`, `restic`/`borg` units; `kscreenlockerrc` on KDE, `gsettings` on GNOME | None |
| **Health** | Failed units, disk nearly full, errors this boot | 4.2, 4.3 | None |

**"Should I be on this network?"** Athena can't know a network is safe, and must say so. It can list concrete reasons for concern. It never disconnects you. It only suggests the command.

| Rule | Trigger | Meaning |
|---|---|---|
| `net.wifi.open` | No encryption | Anyone nearby can read unencrypted traffic. **Strongest warning** |
| `net.wifi.weak` | WEP or WPA1 | Broken encryption. Treat as open |
| `net.wifi.unknown` | Network isn't on your trusted list | Not a problem in itself. Advice is to use a VPN, and to avoid logging in to things that matter |
| `net.wifi.autoconnect_open` | A saved open network has autoconnect on | Anyone can name a network the same, and your laptop would join. Good to turn off |
| `net.wifi.gateway_changed` | On a known network, the gateway's hardware address differs from before | Could be a new router, or someone impersonating it. `possible` confidence only. Needs the optional store below |
| `net.dns.private_on_public` | DNS points at a private address on an untrusted network | The network's owner sees your lookups |
| `net.vpn.none` | No VPN on an untrusted network | Information only, not a failure |
| `net.iface.unexpected_route` | A second default route | Traffic might be leaving a way you didn't expect |

Your **trusted networks** are a list only you add to (`athena overview trust add NAME`), the same principle as the Web tool's scope. Athena never adds one for you. Nothing about the network is recorded unless you ask, because a list of where you've been is sensitive. So `gateway_changed` only works for networks on the trusted list.

**Reads only, so:**
- Never a Wi-Fi rescan: `nmcli` uses `--rescan no`.
- Never reads private keys, `/etc/shadow`, or the contents of other users' files.
- Never prompts for a password. Any command that could gets `-n`, or isn't run.
- Output contains names of networks, devices and users, so `debug-bundle` redacts them (3.6).

**Fix suggestions** follow 4.1: copy-only, with what the change does and how to undo it.

**Real findings have real caveats:** "Secure Boot off" isn't an emergency on many machines, and a desktop in a locked house has different needs from a travelling laptop. Findings say why something matters and who should care. Severity stays modest unless something is really exposed. An open SSH server with password login, reachable through the firewall, on an untrusted network, is the kind of combination worth a high severity. That one needs rules that combine sections.

### 4.13 Plain-English questions: `athena ask`

```
athena ask "who can ssh into my laptop"
athena ask "is this wifi safe"
athena ask "why is my computer slow"
athena ask "what does tar -x do"
```

**No AI, as you required.** No model, no network, no cloud or local LLM. Same question and same system, same answer. This is **retrieval over a written catalogue**, not language understanding, and the docs must say so plainly. It will miss odd phrasings, and that's a limit worth accepting: when it isn't sure, it says so and shows the closest options, rather than guessing.

**How it works**

1. Each domain ships `questions.json`. Every entry has several example phrasings, an answer type, and what it runs: `{"id": "ssh.who", "ask": ["who can ssh in", "who has access to my machine", ...], "checks": ["ssh.*"], "lesson": "ssh-basics"}`.
2. **Normalise:** lowercase, drop filler words, a small stemmer, a hand-written synonym table (`wifi` = `wi-fi` = `wireless`, `laptop` = `computer` = `machine`, `slow` = `sluggish` = `laggy`), and typo tolerance with `difflib`.
3. **Score** with BM25 over the phrasings, in pure Python. Should be well under 50 ms for a few hundred entries, to be measured.
4. **Extract** a few things: a command and flag (`tar -x`), a service, a package, an address. Each is validated like any other parameter (4.1), and never put into a shell string.
5. **Answer** by running the same read-only checks as `overview` and printing a short sentence first, then evidence, then one thing to do next, then a line on how to learn more. The answer is built from findings, so nothing is invented.
6. **Show how it matched:** `Answering: "Who can log in over SSH?"`. If that's wrong, you can see why at once. `--why` shows the scores. The top three show if the best match isn't clear, and below a threshold it says it doesn't know, and offers `athena overview` and `athena explain`.

It never changes anything. A question like "turn off bluetooth" is answered with the command to copy.

**Surfaces:** `athena ask`, `--json` (the question matched, score and findings, for scripts and AI readers), and an Ask box in the TUI. Questions also cover existing CTF lessons, so `athena ask "what is a buffer overflow"` works.

**Tests**

- **Golden corpus:** 200+ real phrasings with expected answers, kept separate from the catalogue's own examples, so it measures phrasings the catalogue wasn't written from. Accuracy is reported, and a test fails if it drops.
- **Negative corpus:** 100+ questions it should refuse, like "what's the weather" or "is my code good". False matches here matter more than misses.
- **Injection:** hostile questions never reach a command, and are sanitized.
- Determinism with hash seeds, and no AI libraries (2.3).

**Risk:** this can feel dumb next to a chatbot, and that risk can't be designed away. It's useful if its answers are always true and show their evidence, and the docs promise only that. If the golden corpus can't reach about 85% on realistic phrasings, narrow what's promised rather than adding a model.

### 4.14 Root: collect with sudo, judge as yourself

Some answers need root. On the owner's machine, `/etc/ssh/sshd_config` is root-only, so "who can SSH in" can't be fully answered without it. Athena as a whole still shouldn't run as root, because it parses files from strangers, and could leave files owned by root in your folders.

```sh
athena overview                     # as you: checks what it can, and lists what needs root
sudo "$(which athena)" collect      # as root: only saves read-only data
athena overview                     # as you: now includes that data
```

**How it works**

- **Root only collects.** `athena collect` runs a second fixed list of read-only commands in `safety/probe.py`, kept apart from the normal list, and writes one snapshot. It takes no paths, and none of its commands are built from text it read, apart from validated names like users and disks.
- **Judging runs as you.** Rules read the snapshot without root, so the rules and most parsing run unprivileged. The snapshot is treated as untrusted input, like `--from-snapshot`.
- **You can read it first.** It's plain JSON, and `athena collect --print` shows what would be saved, without saving.
- **Ownership.** It's written to `~/.local/share/athena/collected/` of the user in `SUDO_UID`, owned by them, mode 0600. Without `SUDO_UID`, as in a real root login, it prints to stdout and writes nothing. It opens the file without following links, because the folder belongs to an unprivileged user.
- **It goes stale.** The snapshot records when it was collected. Findings say so, like "from a snapshot 3 days old". After 30 days, or a new boot for anything that depends on the boot, it's ignored, and the section reports `needs_root` again.
- **Deleting it.** `athena collect --forget`.

**Everything else refuses root.** When the effective user ID is 0, any command other than `collect`, `--help` and `explain` stops and explains why. `--allow-root` overrides it. For CTF, Steg and recipes, it also requires bubblewrap, since without the sandbox a crafted file would have full root. This is the check that can ship first (Phase 3b).

**What it collects**

| Area | Command or file | What's kept |
|---|---|---|
| SSH settings | `sshd -T` | The effective settings, like root login, password login and `AllowUsers` |
| Other users' SSH keys | Each login user's `authorized_keys`, through `ssh-keygen -lf` | Fingerprint, type, comment and options. Files are opened without following links |
| Sudo rules | `sudo -l -U USER` for each login user, or `/etc/sudoers` and its `.d` folder | Who can do what, and which rules need no password |
| Empty passwords | `/etc/shadow`, read inside the collector | **Only the names of accounts with an empty password.** No hashes are kept, printed or logged |
| Open ports | `ss -tulnp` | Port, address and program name |
| Disks | `smartctl -j -H` for each disk `lsblk` lists | Health result and key counters |
| Logs | `journalctl -p err -b -o json`, capped | Only what the rules need, marked `trust: external` |

**What it never does**

- Read private keys, whether under `~/.ssh` or `/etc/ssh/ssh_host_*_key`.
- Keep password hashes or file contents beyond the table above.
- Change anything, or apply a fix. Root here never means `athena fix`.
- Install anything setuid, a polkit rule, a service or a sudoers entry. Athena never asks for your password, and it doesn't keep root between runs.

**Replaces:** the `ingest` routes in 4.1 and 4.12 as the main way to get this data, since they needed one command per fact. A person who won't run Athena as root can still use `ingest` with output they made themselves, so it stays as the fallback.

**Tests**

- Every section works with no snapshot, and reports `needs_root` rather than guessing.
- `collect` never writes anything but the snapshot: run with a fake root and fake commands, then compare folders.
- **Secrets:** a fixture `/etc/shadow` with planted hashes, and planted private key files. None of those bytes may appear in the snapshot or in output.
- A symlink placed at the snapshot's path, or as a user's `authorized_keys`, isn't followed.
- Root refusal: every command in `tests/cli_tree.json` is either refused or on the short allowed list, so a new command can't skip the check.
- A stale snapshot is ignored and reported.

**Risks.** Running as root is the riskiest thing in this plan. A bug in the collector matters more than anywhere else, so keep it small, stdlib only, and without importing Rich, Textual or any tool. Reading other users' `authorized_keys` as root is where symlink tricks matter most.

### 4.15 Warnings and defence

**Owner's clarification on Wi-Fi:** a secure network is fine, so no warning at all. Warnings are for public ones. Athena can't tell who runs a network, so "public" here means open or badly encrypted. A password-protected cafe network gets no warning, a known limit.

**Built:** `athena overview activity` and `athena overview watch` (foreground, every 30 seconds, nothing kept). Failed SSH logins and sudo attempts, logins that worked after failures, and port scans if the firewall logs them.

**Defence stays advice.** Athena never blocks an address or changes a rule. A wrong block can lock you out, and addresses in logs can be forged, which would let someone make Athena block whoever they like. It suggests fixing the weakness first, then fail2ban.

**Later:**
- Warnings without keeping a terminal open: the opt-in passive line from 4.10.4, or a desktop notification, using the login start from 4.9. A resident listener is the case 1.4 sends to Rust.
- What changed since last time, like a new SSH key, a new account or a new listening port. It needs a stored baseline, opt-in.
- `last` and successful logins beyond SSH.

---

## 5. Phased migration

**Branch:** `linux-poweruser`, cut from `main` once the assist tuning has landed. If the main checkout is still in active use, use a separate worktree: `git worktree add ../athena-poweruser -b linux-poweruser main`. Merge `main` in regularly. Each phase ends with `uv run pytest -q`, ruff and `scripts/trial.py` passing.

Sizes are lines changed, a rough judgement. Phases 0-4 are independently shippable to `main`.

**Keeping `athena ctf ...` working, across every phase:**
- `tools/` doesn't move.
- `tests/test_cli_compat.py` snapshots the whole command and option tree, using the walk `manual.py` does. Removals fail the test.
- `tests/test_challenges.py` and `scripts/trial.py` must not drop.
- Shim aliases stay until the last phase.

**Order changes from revision 1:** flag notes come first as a quick win. Background and shortener are added after CLI help, because shapes need the flag tables, and tips need the assist split. Packages stay before CLI help, since install hints use the backends.

### Phase 0: Baseline (under 200 lines)
Add CI (tests, ruff, Python 3.13-3.15), the CLI compatibility test, a benchmark script with a small corpus, and `scripts/hook_cost.py`. Record ADRs.
- **Risk:** low. CI may reveal environment assumptions, like bubblewrap in runners.

### Phase 1: Flag notes, curated (about 200-300 lines plus data)
4.11's early slice: `cli_assist.py` commands in `athena assist` and the TUI preview. Also fix the bash hook's 1,197 µs by checking the marker before forking. That fix is small and has value on its own.
- **Risks:** noise, covered by line-budget tests. Curated text wrong for a tool's version (`binwalk` in particular has changed between major versions, from memory): check against real tools.

### Phase 2: Thin vertical slice (about 800-1,200 lines)
`athena system boot`, end to end: `contract/`, `safety/probe.py`, `domains/system` with collector → snapshot → rules, two rules, one lesson, text and `--json` and `--from-snapshot`, a basic TUI page, tests. `actions[].explain` is in from the start, reusing Phase 1's data. **Nothing existing moves.**
- **Risk:** low. Keep the schema at version `0` until Phase 4 proves it on CTF data.

### Phase 3: Speed and containment (about 500-800 lines)
- **Flag search:** brace-anchored prefilter and `islice`, with a property test comparing old and new (one seed isn't enough).
- **Lazy CLI:** load only the tool named in `argv`, all for help and manual, with failure reporting preserved. Target under 130 ms.
- **`isolated.py`:** replace pickle with JSON frames both ways, with a dotted-name allowlist for functions and exception types (`test_errors_are_raised_again_with_their_type` needs this), and frame limits.
- **Sandboxed worker:** bubblewrap with read-only binds of the Python install and the target, at its real path so output doesn't change. Bind the parent for single files, since `brief.read` reads neighbours. Route the CLI's `collect` through it too.
- **No bubblewrap:** keep working, but report `capabilities.sandbox: false` with a visible warning. Later, route `screen`'s decoding the same way.
- Update README and CLAUDE.md.
- **Risks:** binds for `uv tool`, editable and managed Python; the 2 GiB memory limit against 128 MiB media (the 400 MiB peak suggests fine, but test it); nested recipes beyond `true`.

### Phase 3b: Refuse root (under 100 lines)
The refusal in 4.14, on its own, because it closes a gap that exists today: without bubblewrap, `sudo athena ctf analyze` would parse hostile files as full root. `collect` doesn't exist yet, so only `--help`, `explain` and `--allow-root` get through.
- **Risk:** low. Check that `athena update` and `athena assist install` still say something sensible.

### Phase 4: Contract across all tools (about 1,500-2,500 lines)
Add `Finding` fields with defaults. `--json` and `--format ndjson` everywhere; exit codes; stable output; `schema` and `catalog`. Replace title-text matching with `rule` at the 12 sites. Contract becomes `1`.
- **Risk:** many small test updates. `tests/test_no_empty_findings.py` and `tests/core/test_report.py` need care.

### Phase 5: Domain boundaries (about 2,000-3,000 lines, mostly moves)
Introduce `Domain`. Move modules per 2.4 in small commits with `sys.modules` aliases. Add hooks per 2.5. Split data files, including flag notes. Replace `test_architecture.py` rules with 2.3. Make `Tool.domain` required. Group the sidebar by domain, keeping `q Quit` visible at 100 columns.
- **Risks:** monkeypatching through shims; old progress files must load; conflicts with other assist changes, so finish in-flight work first.

### Phase 6: System and services catalogue (about 2,000-3,000 lines)
All rules from 4.2 and the services part of 4.3, `athena doctor`, TUI pages. `AnalysisPane` is file-oriented, so split out a generic findings pane first.
- **Risks:** false alarms: ship conservative values, and collect snapshots from real machines. Sampling window against "the UI must never freeze": run in a worker.

### Phase 6b: Machine overview (about 1,500-2,500 lines)
All of 4.12 and 4.14: `athena overview` and its sections, the trusted-network list, `athena collect` and its snapshot, `ingest` as the fallback for root-only data, rules that combine sections, redaction, and a TUI page. Depends on Phase 2's probes and Phase 6's findings pane, and on Phase 7 for "Staying current", which can arrive later.
- **Risk:** a false "you're safe" is the worst outcome here, so every section must report what it couldn't check, and tests must cover every `needs_root` path. Multi-distro differences (`ufw`, AppArmor, iwd or wpa_supplicant without NetworkManager) report `unsupported`, never a guess.

### Phase 6c: Plain-English questions (about 800-1,200 lines plus catalogue)
All of 4.13: normaliser, BM25, extraction, `athena ask`, TUI box, and both corpora. Each later phase adds its own questions.
- **Risk:** expectations. Keep the docs honest about what this is.

### Phase 7: Packages (about 1,500-2,500 lines)
First task: run each dnf5 command by hand, recording output, rights, what it writes, and speed. Fedora backend, then flatpak, then apt and pacman from fixtures.
- **Risk:** highest-stakes advice in the plan. Review every template by hand. dnf5 text output may change: fail with a `failed` check, never a wrong finding.

### Phase 8: General CLI help and man-derived flags (about 1,500-2,000 lines)
Split `cli_assist.py` per 4.4; per-distro install hints; `athena cmd explain` and `check`; the strict man parser and its cache; flag notes across all surfaces, recipes included. Existing assist tests must pass with CTF ideas on.
- **Risks:** noise, so keep the 3-idea limit and add per-domain switches. A wrong man-derived meaning, so the accuracy table is the gate. If it can't reach zero wrong on it, man-derived notes stay in `e1` and `cmd explain` only.

### Phase 9: Optional login start (about 500-800 lines)
**Optional, and off by default.** Tips no longer depend on this (4.10.7). What remains is once-per-boot records. It's the lowest priority of the new work.
Unit templates, `athena.background`, `athena background on|off|status|uninstall`, the hook's learn path behind the marker, budgets, tests, `scripts/idle_audit.py`, and `doctor --self` figures. First job: boot and failed-unit records once per boot. **No tips yet.** Run on the owner's machine for a week and compare with the budgets before Phase 10.
- **Risks:** real unit behaviour is unmeasured: logout ordering, `ExecStop` timing, sandbox directives in user units. Hook bugs affect every prompt, so the no-block tests must be thorough. A background job silently failing after a Python upgrade, hence `ConditionPathExists` and `status`.

### Phase 10: Shortener (about 1,500-2,500 lines plus catalogue)
Learns when a terminal closes (4.10.7), not from a timer, and doesn't need Phase 9. First task: test exit hooks on closing a window, in each shell. Do these in order, each shippable:
- **a.** Shapes and the store, `athena tips data` and `forget`. Secret tests. **README and CLAUDE.md change here**, before any data is recorded.
- **b.** Alias matching and synonyms, on demand only: `athena tips`, mute, level. Live with it.
- **c.** Witness-tested rewrites and clusters.
- **d.** Outcomes, passive line and backoff. Off for a further week in the owner's own use before it's on for others.
- **Risks:** this is the riskiest for **trust**. One wrong tip or one annoying week can lose a user for good. A secret reaching the store is the worst failure, hence allowlist shapes and tests. Shell startup output breaking something (Powerlevel10k, IDE terminals), so test these. Tips could be too rare to matter, which is an acceptable failure.

### Phase 11: Suggestions, learning and debug bundle (about 1,000-1,500 lines)
`athena suggest`, lessons, `doctor --self`, `debug-bundle`, with redaction tests planted with fake secrets.
- **Risk:** a redaction miss. Tell people to read a bundle before sharing.

### Phase 12: Repositioning and release (about 300-600 lines plus docs)
Rewrite README, `pyproject.toml` (which still says "reconnaissance, OSINT and CTF work"), `ROOT_HELP`, `TAGLINE`, `manual.py`, CLAUDE.md. Debian/Ubuntu and Arch containers in CI. Remove shims. Merge to `main`.
- **Risk:** a tool still importing `athena.core.*` breaks at shim removal; a test finds these first.

### Phase 13: Optional, each needs its own decision
External plugin protocol (about 500-800 lines); `athena fix`; a Rust `athena-probe` if 1.4's evidence appears.

**Renaming:** not needed. Reposition, keep the `athena` name, CLI and folders. A rename would move `~/.config/athena` and `~/.local/share/athena`, and break the hook and documented paths for no technical gain. Suggested tagline: "Understand and improve your Linux system, and learn as you go."

---

## 6. Open decisions for the owner

| # | Decision | My recommendation |
|---|---|---|
| 1 | Rust now? | **No.** Rust only for something that must stay resident, or under the other gates in 1.4. Re-check after Phases 3 and 9 |
| 2 | Merge order | Land the assist tuning **before** cutting the branch |
| 3 | Can Athena ever apply system fixes? | **Copy-only through 1.0**, with previews and undo info. Revisit `athena fix` separately |
| 4 | Rename? | **No.** Reposition only |
| 5 | Break the `--json` shape? | **Yes, once, in Phase 4.** The README already warns formats may change |
| 6 | Non-zero exit when problems are found? | **No by default.** `--fail-on` opts in |
| 7 | Which distros? | **Fedora first.** Debian/Ubuntu and Arch via fixtures, labelled "less tested" until a real user confirms |
| 8 | Network use in system checks | **Off by default**, cached metadata only. `--refresh` is explicit |
| 9 | Run on sandbox-less systems? | Keep scanning, with a **clear warning** and `sandbox: false`. Revisit if Ubuntu testing shows it's common |
| 10 | Third-party plugins | **Recipes and external programs only**, none in-process, before 1.0 |
| 11 | **Revised:** read shell history or command output? | **Never output. Never history files. Allow opt-in shape counts from new commands only**, with the promises changed openly (4.10.5). No history import in this version: it would be tempting and fast, but reads years of data at once, and could be added later as an explicit one-time command |
| 12 | Bundle tldr pages? | **No for now.** Curated notes, local man pages and your own lessons. Revisit for licence and size |
| 13 | Install extras, like `athena[ctf]`? | **Not yet.** After boundaries settle |
| 14 | MCP server or AI integration? | **No.** Good JSON is enough for any AI |
| 15 | Install method for a doctor tool | **Default to uv-managed Python**, so a system upgrade can't break Athena or its background job |
| 16 | User-configurable thresholds and tip rates? | **Not before 1.0.** Fixed and documented, so reports stay comparable and tuning stays in one place |
| 17 | **Decided:** does Athena start at boot by default? | **No. Login start is an optional feature, off by default.** No resident process. Budgets as in 4.9 |
| 18 | **New:** is the 5 MiB resident budget the right meaning of "tiny"? | **Yes.** It's the number that sends anything resident to Rust. If you'd accept 15 MiB, a stdlib-only Python daemon becomes possible, though nothing needs one today |
| 19 | **Changed by 4.10.7:** how long may raw commands sit in tmpfs with tips on? | **As long as that terminal stays open**, with the secret filter, a 1 MiB cap and a warning on disk-swap systems. If this is too long, add a timed read for long-lived terminals |
| 20 | **New:** are passive tips on when someone enables tips? | **Yes, at the slow rate, with one command to turn them off**, and the prompt says so plainly. They've opted in, and the feature's point is telling them. `athena tips on --on-demand` skips them. If it turns out annoying in your own use during Phase 10d, flip this default |
| 21 | **New:** can tips suggest other tools, like `rg`? | **On demand only, never passive**, and never called equivalent. This is your "better tools" idea, and the most Clippy-like part of it |
| 22 | **New:** can Athena add an alias for you? | **No.** It's a dotfile change: copy-only, and "never overwrite a user's files" applies. It can show the alias line to paste |
| 23 | **New:** flag notes on by default? | **Yes, compact, with `explain_flags` to turn them off.** If your own use finds even one line noisy, reduce to `e1` only |
| 24 | **New:** are man-derived notes in the default one-line display? | **Only after they pass the accuracy table with zero wrong.** Otherwise, in `e1` and `cmd explain` only. The prototype gave one wrong result in 53 |
| 25 | **New:** is `athena ask` free of AI for good? | **Yes.** You asked for this, and it keeps answers checkable. Matching a written catalogue only, and the docs say so |
| 26 | **New:** does Athena remember networks you've been on? | **No, only your trusted list.** A location history is too sensitive for the value |
| 27 | **New:** does a high-severity overview finding ever interrupt you? | **No.** It appears when you ask, in `doctor` and `overview`. A later option could add it to the passive line |
| 28 | **New:** how strict is "serious" for tips? | **As in 4.10.7, and strict.** Tune with real use. Fewer is safer than more |
| 28a | **Decided:** can Athena use root? | **Only through `athena collect`, run by a person with sudo (4.14).** It reads a fixed list, saves a snapshot and exits. Everything else refuses root unless overridden. No setuid, service or saved password |

---

## 7. Athena games and selective install

**The calls**

- **Games format:** real commands in a real, throwaway environment. Athena checks the resulting state, never the typed text.
- **Selective install:** one git repository as a uv workspace, with one distribution per part, chosen through extras on `athena`. Parts are found by scanning shared folders, not through entry points.
- **Order:** a small git game ships first, written so it can be lifted out later. It doesn't wait for the modularity work.
- **Plan change:** `docs/plan.md` Phase 5 splits in two, and its first half moves ahead of Phase 4.

**How to read the numbers.** Everything was measured on one Fedora 45 machine that was also doing other work, so treat timings as rough.

- **Stayed on the host:** every experiment that created files ran inside bubblewrap on in-memory folders, and nothing was written to the host.
- **Network use:** size-only requests and doc pages. No Kubernetes binaries were downloaded or run.

---

### 7.1 What was measured, and what wasn't

**On this machine**

| Thing | Result |
|---|---|
| Present | git 2.56.1, bwrap 0.13.1, podman 6.2.1, Docker 29.10.1, tmux 3.8, sshd, nmap, nft, jq, gpg, openssl, psql, nano, vim |
| Missing | kubectl, kind, k3d, k3s, minikube, helm, kubeconform, shellcheck, sqlite3, docker-compose, `script`, busybox, slirp4netns |
| Rootless basics | subuid range present, and pasta, newuidmap and fuse-overlayfs installed. Controllers delegated to the user service: cpu, io, memory, pids. SELinux enforcing. `dev.tty.legacy_tiocsti = 0` |
| User's Docker | User is in the `docker` group and the socket is reachable. Four real images, including two Postgres ones |
| `~/.kube` | Absent |

**Sandbox behaviour, using `core/sandbox.py`'s `_bwrap_arguments`**

| Test | Result |
|---|---|
| git: init, branch, merge, bare remote, push, clone, bisect, stash, reflog, worktree | All work. `rebase -i` starts when driven by `GIT_SEQUENCE_EDITOR`, but my test edit hit a conflict, so a clean run is unproven |
| Build a 13-commit repo | 168 ms median |
| Second, read-only sandbox over the same files, 3 git calls | 17 ms average (9 ms for bare bwrap). Tested nested inside an outer sandbox, on memory |
| `git status` in a repo with `core.fsmonitor` set | **It ran the configured command.** A check must never run git on the host |
| `HOME`, `/home`, `~/.ssh`, docker socket, `/run` | `HOME` is `/work`, `/home` is empty, and the socket is unreachable. `git config --global` wrote to `/work` |
| `chmod`, `chown`, `sudo` | chmod works. `chown` fails with "Invalid argument". sudo is blocked by no-new-privileges. A setuid bit can be set but grants nothing |
| Interactive shell in a private pty **with** `--new-session` | **Broken.** "no job control", and Ctrl-C did not stop `sleep` |
| Same shell **without** `--new-session`, using `pty.fork` | **Works.** Job control, Ctrl-C and `jobs` all behave |
| `--new-session` plus an inner `TIOCSCTTY` or `setsid --ctty` | Operation not permitted |
| `lo` | Up by default. Local HTTP server and `curl` return 200. Connecting to 1.1.1.1 is refused |
| `bwrap --cap-add CAP_NET_ADMIN` | Did not allow `ip link add` or `nft` |
| `unshare -Urn` inside the sandbox | **Works.** veth pair, second network namespace as "host B", ping, HTTP 200, and an nft rule that blocks it. No privileges needed |
| sshd on 127.0.0.1:2222, key login | Works with `UsePAM no`. `--ro-bind-data` over `/etc/passwd` gives a `lab` user with home `/work`. `/etc/group` must also be replaced, because the real group name still showed |
| `systemctl --root=DIR enable`, `is-enabled` | Work |
| `systemd-analyze verify` | Needs `--tmpfs /run`, then correctly reports a bad `Restart=` value |
| `systemctl status`, `journalctl` | Fail: no init, no bus, no journal. `systemd-journal-remote` isn't installed |
| `docker` in the sandbox | Clear connection error, no socket |
| `podman` in the sandbox | Fails on `newuidmap: write to uid_map failed` even with `/sys` and `/run` added. **Rootless podman can't run inside bubblewrap** |
| DNS | `/etc/resolv.conf` is a dangling link in the sandbox, so `dig` and bare `ncat -l` fail. A lab must supply its own |
| Podman and Docker `--version` under `ulimit -v` 2 GiB | Work. This says nothing about long-running Go servers |

**Dependency sizes, from installed files and `uv.lock`**

| Set | Packages | MB |
|---|---|---|
| Today, no extras | 28 | 46.0 |
| Today, with `snip` | 30 | 297.9 (the installed tool folder here is 306 MiB) |
| typer, rich, textual (core) | 16 | 18.1 |
| Core + pyyaml + pillow + httpx (CTF part) | not counted | about 43.3 |
| Core + screen's dependencies | 21 | 41.2 |

- PySide6-essentials alone is 251 MB. Pillow is 20.4 MB.
- typer pulls in pydantic and pydantic-core, about 7.4 MB. Athena can't drop that.

**Athena's own code**

Total 749 KiB: CTF about 320 KiB, OSINT 103, Screen 36, Linux 17, the rest about 273 KiB.

**So the code size barely matters.**

- A games-only install is 18.1 MB against 46.0 MB, because it skips Pillow and httpx, not because it skips Athena's code.
- A CTF-free install that keeps everything else saves only about 320 KiB, since OSINT and Screen still need those dependencies.
- The real gains are that nothing unwanted is on the machine, help is clearer, and an update has a smaller blast radius.

**Import costs**

| Import | ms |
|---|---|
| `python -c pass` | 21 |
| `typer` | 113 |
| `textual.app` | 287 |
| `importlib.metadata` | 49 (about 28 over bare Python) |
| `entry_points(group=...)` | 13 more, with 74 distributions present |

Neither typer nor textual imports `importlib.metadata` on their own. Entry-point discovery therefore adds about 40 ms to every command, against Phase 3's 130 ms target.

**What breaks a games-only install today.** I blocked ten modules at import time: `flags`, `layers`, `wordlists`, `context_words`, `media`, `next_steps`, `recipe_scan`, `writeup`, `progress`, `cli_assist`. This ran against Phase 3 as it stood mid-work.

- **Failed:** `core.sandbox`, `core.recipes`, `core.report`, `tui.analysis`, `tui.recipes_ui`, `tui.app`, `assist_cli`, and `build_app` with every tool.
- **Survived:** `core.tool`, `core.registry`, `tui.pane`, `core.learning`, `manual`, `import athena.cli`, and `build_app(only="system")`.
- **Tools that still loaded with the set blocked:** osint, indicators, screen and system.

**Packaging trial (real uv and hatchling, offline, in memory)**

- A root package `athena` with extras pointing at workspace members locks and builds, including the cycle where `athena-games` depends on `athena`.
- `uv tool install '.[games]'` puts in only core and games.
- `uv tool install --force 'athena[games]'` cleanly removes a part that was installed before (tested with hand-built wheels).
- The receipt keeps the shape `core/update.py` already reads: `{ name = "athena", extras = ["games"], directory = "..." }`.
- Running that command from a live process replaced its environment, and the process kept running.
- `uv sync --package athena-games` gives an environment with just core and games.
- Split source roots: `import athena.tools.ctf` fails with plain `__init__.py` files and works when core's `athena` and `athena.tools` use `pkgutil.extend_path`.

**Not tested**

- A member whose `src/athena/...` has no `__init__.py`, under hatchling.
- A real editable install across split roots. I used `PYTHONPATH`.
- Dev dependency groups per member.
- Install times with real dependencies.
- Podman with a private store, because it writes files.
- `kube-apiserver` or KWOK inside bubblewrap, including their memory use. Nothing was downloaded.
- `kind`.
- `systemd-run` limits.
- `tcpdump` capture.
- Any distro other than Fedora, including Ubuntu's AppArmor restriction. CI status is also unknown: `gh run list` returned nothing.
- The full test suite.

---

### 7.2 What makes these good for learning

**The format: a real shell, a throwaway world, a stated outcome.** Each level drops the learner into a bash shell in a prepared environment and states what should be true at the end, like "the login commit belongs on `feature/login`, and `main` shouldn't contain it." The learner uses the real program, reads its real errors, and Athena tells them when the state is right.

**Why it beats a tutorial**

- A tutorial feels fine because the reader recognises each step. A level makes them recall it and act, and that is what they need at work.
- Mistakes are real and cheap. Seeing git's actual conflict output teaches more than a description of it, and `game reset` makes any mistake free.
- Skills transfer directly: same program, same flags, same `man` page.

**Real against simulated**

| | Real tools in a throwaway environment | Simulated shell |
|---|---|---|
| Fidelity | Exact, including error text and version differences | Only what someone wrote, and it drifts from the real tool |
| Any correct solution | Passes naturally | Must be anticipated command by command |
| `man`, pipes, tab completion, aliases | All work | Rebuilt badly, or missing |
| Cost per subject | Build a world and write checks | Rewrite the tool |
| Setup needed | The program itself | None |
| Safety | Needs a sandbox | Inherently safe |

Real wins. Bubblewrap removes the safety gap for most subjects, and level setup took 168 ms here. Simulation is used only where honesty requires saying so: a Kubernetes cluster with simulated pods (7.3.4).

**How success is checked.** A level lists checks on resulting state. Each check type maps to a fixed command run in a separate read-only sandbox, and Athena compares the output (7.4).

- `git.branch_top_subject` compares commit messages, not hashes, so any path to the same state passes.
- Checks never see typed commands.
- Where a skill changes nothing, like finding which port a program listens on, the setup generates a random answer. The learner runs `game answer VALUE`, so the answer must be discovered, not guessed from a walkthrough.

**After each command.** The prompt hook triggers a check, at about 20 ms. When the state is right, the message appears before the next prompt, with no need to type "check". `game check` also works and explains which conditions still fail.

**Hints.** Three steps, each requested by `game hint`:

1. The idea.
2. The tool or concept to look at.
3. The exact command.

The solution is separate, with `game solution`. Hints cost nothing. Athena only records how many were used, shows that nowhere by default, and never types a command for the learner.

**Near misses.** A level can recognise a specific wrong state and say what's off: "You made the branch, but `main` still has the commit." This does most of the teaching, and it's driven by state, not by matching commands.

**After solving, four short blocks. All can be skipped with Enter.**

1. **What changed:** a before and after, like branch tops.
2. **What you ran, and what each flag did.** `core/flag_notes.notes_for` runs on the learner's own commands, captured only while inside the lab. It keeps its rule: a flag with no note gets no text, and nothing is guessed. Today `data/flag_notes.json` holds only `git` and `git log` for git, so the slice adds entries for what it teaches.
3. **Other ways:** a different valid solution, so someone who solved it one way sees another.
4. **Where this bites:** one honest risk note, like what `reset --hard` destroys, plus free links, under the existing "check they load" rule.

**Progress.** Subjects have chapters in a recommended order. **Nothing is locked.** Each chapter ends in a checkpoint level, a realistic mess that needs the chapter's skills.

**Not patronising experienced users**

- Every level opens with a one-line goal. The longer brief comes only with `game brief`. A setting, `games_detail = "goal"`, makes that permanent.
- Any level can be played at any time.
- Starting a chapter's checkpoint first is allowed, and solving it marks the chapter "skipped by you".
- No points, streaks, badges or praise. Progress is plain counts: `git 14 of 30`.
- Levels don't dictate a method. Using `reflog` where the brief expected `reset` is fine, because only state counts.
- Hard variants are additional levels with a stated constraint, like "without moving your working files". Timing and golf scoring are out.

---

### 7.3 Subjects

#### Backends

A level declares one backend. New subjects need only data, unless they need a new backend.

| Backend | What it is | Needs | Verified here |
|---|---|---|---|
| `workspace` | Files and tools in a sandbox | bubblewrap | Yes |
| `netlab` | `workspace` plus `unshare -Urn`, with extra network namespaces as hosts | bubblewrap, `ip`, nested user namespaces | Yes |
| `container` | Rootless podman with a private store | podman, subuid | Partly: only its limits |
| `cluster` | Real Kubernetes API with simulated nodes, in the sandbox | About 403 MB download | No: spike first |
| `read` | Read something, answer a question. Runs nothing | Nothing | n/a |

When a program is missing, the level stays listed and says so. Each subject file gives per-distro install commands, copy-only, and the subject's `read` levels remain open. With no bubblewrap at all, levels can be read but not played, the same rule recipes follow.

#### 7.3.1 Git: the first subject

- **Environment:** `workspace`. Setup builds repos with fixed dates and a lab-only git config. Remotes are bare repos in the same world, which measured fine.
- **Needs:** `git`. For editor levels, `nano` by default, or the learner's `$EDITOR` if it's found.
- **First levels:**
  1. Your first commit: stage only one of two changed files.
  2. Fix the last commit's message.
  3. Unstage a file, and restore a deleted one.
  4. Move a commit to the right branch.
  5. Resolve a merge conflict.
  6. Find a "lost" commit with reflog.
  7. Remove a commit from history with `rebase -i`.
  8. Find the commit that broke things with `bisect`.
- **Feasible:** 30 to 40 levels. Includes stash, cherry-pick, tags, push and pull against a local remote, a rejected push, and a secret committed by mistake.
- **Hard parts:** real pull-request flows don't exist without a server, and SSH or HTTP auth is out of scope. Git version differences are handled by checking state, and by a minimum version per level.

#### 7.3.2 General Linux

- **Environment:** `workspace`.
- **Needs:** coreutils and friends. Measured: `grep`, `sed`, `awk`, `tar`, `jq`, `find`.
- **First levels:**
  1. Find the file that's filling the disk.
  2. Fix permissions so a script runs.
  3. Symlink against hard link.
  4. Pack and unpack with `tar`, keeping paths.
  5. Stop the process eating CPU, using a process the setup started.
  6. Use `find -exec` to rename by pattern.
  7. Pipes: top ten IPs in a log.
- **Feasible:** 30 to 40.
- **Honest limits:** `chown` fails, there's one real user, and sudo is blocked (all measured). So users, groups and ownership can't be real in `workspace`. They go in `container`, or wait. Real disks and mounts are out. `/sys` is absent. Lab tools behave like GNU, and levels say so. A plus: the learner's aliases aren't loaded. This machine's shell has `grep` and `rg` as functions, which plan 4.10.6 flagged.

#### 7.3.3 Docker

**The options**

| Option | Real? | Protects the learner? | Needs | Call |
|---|---|---|---|---|
| Learner's Docker daemon | Yes | **No.** Group membership equals root (plan 4.12), and `system prune` would hit this machine's real Postgres images | Docker | **Never by default** |
| Docker socket into the sandbox | Yes | No: full escape | Docker | **Rejected** |
| Rootless podman inside bubblewrap | n/a | n/a | n/a | **Measured impossible** |
| Rootless podman outside bubblewrap, private store, learner's shell in the sandbox talking to it over a private socket | Yes | Store and home yes, with the gap below | podman, subuid | **Chosen** |
| Learner's shell inside an outer container with nested podman | Yes | Strongest | Large image, nested setup | Later, if the gap matters |
| Simulated `docker` command | No | Yes | Nothing | **Rejected:** only ever partial, and it teaches the imitation |
| Dockerfile reasoning only | Partly | Yes | Nothing | **Included** as `read` levels |

**How it would work**

- Athena starts `podman system service` outside the sandbox with its own `--root`, `--runroot`, `--tmpdir` and a private `containers.conf`, under `~/.cache/athena/games/containers/`.
- The socket is bound into the sandbox.
- `podman` and a `docker` wrapper call `podman --remote` there.
- The learner's run folder is bound at its real host path, so `-v ./data:/data` means the same to both sides. `worker_prefix` already uses the same trick.
- SELinux labelling is disabled in the private config, to avoid `:Z` confusion on Fedora.

**The honest gap.** Anyone with that socket can ask podman to mount any host path the user can read, like `-v /home/you:/x`. That's accepted for first-party levels, where the threat is a learner's mistake and the wrapper refuses paths outside the run folder. The wrapper can be bypassed, for example with `curl --unix-socket`. So **`container` is first-party only, never for community levels.**

**Other details**

- Images are pulled once, after the person agrees, pinned by digest. Alpine is 3.87 MB on Docker Hub. Containers run with `--network=none` unless a level needs a network, then pasta.
- If only Docker is installed, the level says why Athena won't use it and shows the podman install command.
- **First levels:** run and read a container's output; find and stop a running container; write a three-line Dockerfile and build it; fix a build where a bad layer order breaks caching (checked through image history); use a volume so data survives removal; give two containers a network.
- **Feasible:** about 15 to 20 real, plus about 6 `read`. Compose only if a provider is present. It's missing here.
- **Unknown until the spike:** all of the private-store path.

#### 7.3.4 Kubernetes

**The options.** Sizes are from download headers, November 2026 versions.

| Option | Teaches | Weight | Fits the sandbox? | Call |
|---|---|---|---|---|
| Fake `kubectl` | The imitation | Small | Yes | **Rejected** |
| Manifest checks only | YAML and fields, not behaviour | Small, `kubeconform` is absent here | Yes | Only as `read` levels |
| kind | Everything, with real pods | kind 10.5 MB, kubectl 61.9 MB, plus a node image and a container engine | No | Optional later. Rootless needs iptables modules this machine doesn't have loaded (only `nf_tables` showed), so a root setup step first. Writes to `~/.kube/config` unless told otherwise |
| k3d | Same | Needs an engine, and uses the learner's Docker by default | No | **Rejected** |
| k3s rootless | Same | One large binary, systemd user setup | Not tried | **Not chosen** |
| **API server + etcd + controller manager + scheduler + KWOK, plus real `kubectl`** | The real API, validation, controllers, RBAC, scheduling. **No real containers** | kubectl 61.9, apiserver 95.9, controller-manager 79.4, scheduler 51.1, kwok 90.9, etcd 23.9: **403 MB** | Should: loopback only. **Untested** | **Chosen, gated on a spike** |

**Why.** Most beginner Kubernetes errors live in the API layer: selectors that don't match, bad YAML, rollouts, RBAC, resource limits, namespaces. KWOK updates node and pod status the way a kubelet would, and `kwokctl` has a binary runtime on Linux. The upstream docs also describe simulating logs and exec through `ClusterLogs` and `ClusterExec`, with exec running where KWOK runs, not in a container.

**What this means honestly**

- Pods show `Running`, but nothing runs.
- `kubectl logs` and `exec` are authored stand-ins.
- No traffic flows through Services. EndpointSlices still fill in, so selector-matching checks are real.
- CrashLoop is scripted through KWOK stages.
- **Every level says at the start: "This cluster has no real containers."** If a level can't be honest under that limit, it doesn't ship.

**Protection.** `KUBECONFIG` points inside the run folder, `~/.kube` isn't there, and the private network can't reach a real cluster.

**Other details**

- **First levels:** list things and describe a pod; create a Deployment from a manifest; scale it; fix a Service whose selector matches nothing; roll out, then roll back; grant a Role so `auth can-i` says yes; fix a pod stuck Pending because of a taint.
- **Feasible:** 15 to 20 with the spike passing. If it fails, 6 to 10 `read` levels on manifests only.
- **Program downloads:** this would be the first time Athena downloads programs. Pinned URL, SHA-256, explicit consent, stored by hash, only ever run in the sandbox. See decisions 34 and 35.
- **Memory:** unknown. The spike must measure it. `ulimit -v` may break Go servers, so this backend uses a cgroup limit where available.

#### 7.3.5 Recommended additions

Ordered by how often the skill matters and how well it fits.

| Subject | Why | Environment and needs | First levels | Feasible |
|---|---|---|---|---|
| **Regex and text tools** | Used everywhere. Cheap, and no setup | `workspace`; GNU `grep`, `sed`, `awk` | Match dates in a log; fix a greedy match; rewrite with capture groups; extract a column | 15-25 |
| **Bash scripting** | The glue of all ops work | `workspace`; `bash` | Make a script handle spaces in names; fail correctly on errors; loop over files; parse arguments. Checked by running the learner's script on hidden inputs | 15-25 |
| **SSH** | Daily tool, and easy to get wrong | `netlab`; `ssh`, `sshd`, `ssh-keygen`. Measured working | Make a key and log in; fix permissions on `.ssh`; write a config entry; jump through a host; forward a port | 10-15 |
| **Networking and HTTP** | Most "it's broken" problems | `netlab`; `ip`, `ss`, `curl`, `nft`, `jq` | Find what's listening on a port; fix a missing route; find the firewall rule blocking a request; read status codes and headers with `curl`; pull a field from a JSON API with `jq` | 15-25. DNS only if a lab server works: `resolv.conf` is broken in the sandbox, so it needs its own small server |
| **Security basics** | Defensive habits. Exploits stay in the CTF part | `workspace` or `netlab`; `openssl`, `gpg`, git | Find a secret committed to history; verify a checksum; read a certificate; fix a world-readable key; sign and verify a file | 10-15 |
| **SQL** | Very widespread, and an easy format to verify | `workspace`; `sqlite3` CLI. Missing here, so the install hint matters. `python3 -m sqlite3` is a possible fallback, untested | Select with a filter; join two tables; fix a bad update; add an index and read the plan | 15-20 |
| **systemd** | Real, but limited | `workspace`; `systemctl --root`, `systemd-analyze` | Write a valid unit; fix what `verify` reports; enable it under `--root`; write a timer's calendar expression; set restart behaviour | 8-12 |

**systemd, honestly.** Starting services, `status` on a real unit and `journalctl` don't work in the sandbox (measured). Touching the learner's real user units would break the safety model, so that's out. These levels teach unit files, not live operations. A later option is a systemd container, under `container`.

**Rejected for now**

- **Cloud and Terraform:** need accounts or heavy fakes.
- **CI/CD:** nothing real to run offline.
- **vim and tmux drills:** real, but they test keystrokes, not state.
- **Language tutorials:** plenty exist, and they're not Athena's job.

---

### 7.4 Safety model

**Where things run**

```
Athena (host)              never runs a learner's or a level's command itself
  |- private pty           one per play, so nothing reaches the real terminal directly
  |    `- Lab sandbox      bwrap: setup scripts, then the learner's bash. Run folder writable
  |- Check sandbox         bwrap: run folder read-only. Fixed commands, output captured
  |- Control channel       two FIFOs in a run-only folder: fixed verbs in, plain text out
  `- (container only) podman service with a private store, on the host
```

**Why two sandboxes.** Checks must never run on the host, because a repo's `.git/config` can run programs on `git status` (measured with `core.fsmonitor`). Checks also pass `-c core.fsmonitor=false -c core.hooksPath=/dev/null` with `GIT_CONFIG_NOSYSTEM=1`. A second read-only sandbox also still works after the learner has killed everything, and can run from the CLI after they've left.

**Live state is the exception.** Listening sockets and processes aren't visible from a new sandbox, so `netlab` and `cluster` use a small helper started inside the lab. Its results are treated as untrusted, and it only affects the game. If a learner kills it, `game check` says to reset.

**What `core/sandbox.py` can and can't do today**

| Need | Today | Change |
|---|---|---|
| Interactive shell | `run` uses `stdin=DEVNULL`, and `--new-session` breaks a tty (measured) | New `lab_arguments()`. No `--new-session`, because each play gets its own pty, so `TIOCSTI` can only reach the lab's own shell |
| State that survives | `/work` is a tmpfs | `--bind` a run folder |
| Long session | `MAX_TIMEOUT = 300` and `ulimit -t` | No wall-clock limit, ends with the player |
| Real terminal | `TERM=dumb`, `NO_COLOR` | Real `TERM`, colour allowed |
| Identity | Host user and hostname visible | Generated `/etc/passwd` and `/etc/group`, hostname `athena-lab` |
| Unrelated binds | `/wordlists` from `wordlists.root()` (`sandbox.py:291`) | Absent in labs. The import goes in M2 |
| Fork bombs, memory | `ulimit` only | `systemd-run --user --scope -p TasksMax -p MemoryMax` where available, else `ulimit`. `ulimit -u` isn't used because it counts all the user's processes. Untested |
| Disk fill | Per-file limit | Same, plus the existing `_too_big` style watch |

`lab_arguments()` shares a base with `_bwrap_arguments`, and doesn't weaken `run`. An architecture test asserts that `run` and `worker_prefix` still pass `--new-session` and still have no writable bind other than `/work/out`.

**What protects what**

| Asset | Protection |
|---|---|
| Learner's files | `/home` is empty in the sandbox. `HOME` is the run folder |
| Git config and credentials | Lab-only `.gitconfig`, no helpers, `SSH_AUTH_SOCK` cleared by `--clearenv`, `/run` absent |
| Docker daemon | Socket absent, Docker never used |
| Podman store | Private `--root` |
| Kubeconfig | Private `KUBECONFIG`, `~/.kube` absent, no route to anything |
| Network | Off by default. Only loopback and lab namespaces (measured) |
| System | Read-only, no capabilities, no-new-privileges. `sudo` fails (measured) |

**Host handling of the run folder**

- Athena never reads learner-written paths on the host.
- It writes `[[setup.files]]` only into a brand-new folder before any script runs. Paths must be relative with no `..`, files are created with `x` mode, and links are not followed.
- Reset and clean run inside a sandbox that does `chmod -R u+rwX` and `rm -rf`, because learners will make `chmod 000` folders, and a symlink must never lead a host-side delete elsewhere.
- Everything crossing back to Athena goes through `sanitize` and display rules: `markup=False`, `Text(...)`.

**Terminal escapes.** Bytes from the lab pass through the proxy to the learner's terminal, including from `cat`. For community packs the proxy drops clipboard writes (OSC 52) and DCS, APC and terminal-reply queries. Colours pass. This ships with community packs, not with the slice.

**The FIFOs.** Athena holds both ends open, so opening one can't block, unlike the hook case in plan 4.9. Only a short list of verbs is accepted, and anything else is ignored. `--die-with-parent` still applies.

**Community levels**

| Allowed | Not allowed |
|---|---|
| TOML level data, as text and files, with size limits | Python, or any code run outside the sandbox |
| Bash setup and check scripts, run only in the lab or check sandbox | `container` and `cluster` backends |
| `workspace`, `netlab` and `read` backends | Downloads, network, host paths, extra binds |
| Their own hints and explanations, treated as untrusted | Escape sequences in text, new check types |

Packs reach a machine only by a person putting them in `~/.config/athena/games/`. There's no `athena games add URL` in this version. The first time a pack is played, Athena says once: "This wasn't written by Athena. It runs in the sandbox, with no network and no access to your files." The remaining risk is a sandbox or kernel bug, the same risk as recipes today.

**`CLAUDE.md` rules: what changes**

| Rule | Status |
|---|---|
| "Anything that runs a tool on a challenge file goes through `core/sandbox.py`" | Unchanged. **New sibling rule:** "Everything a level runs goes through the lab sandbox: setup, the learner's shell, and checks. A level's files are never read or run on the host." |
| The sandbox description: "read-only system and file, time, memory and output limits" | **Changes for labs only, and must say so:** a writable run folder, no wall-clock limit, and no `--new-session` because each lab has a private pty |
| "Nothing runs a suggested command by itself" | **Letter unchanged, one addition:** pressing Play is a person starting a level, and that runs its setup in the sandbox. Hints and solutions are never run or typed. Only `athena games verify` runs solutions, on explicit request |
| "Anything needing network, root or the user's files stays copy-only" | Unchanged. Install commands are copy-only |
| "Without bubblewrap, recipes are only shown" | **Extended:** levels are only shown too |
| "Never overwrite a user's files" | Unchanged and enforced: `athena games new` uses exclusive create, resets only touch run folders, user levels are never edited, and a part's removal leaves their data alone |
| "Text from challenges... is untrusted" | **Extended** to level text from user packs |
| Terminal hook rule | Unchanged. Commands inside a lab don't use the hook. They reach Athena only through the lab's prompt hook, are kept for that play's explanation, and are never written to progress. The README must say so |

**One new rule, the only real exception:** "The `container` backend runs podman outside bubblewrap with a private store, for first-party levels only."

**README privacy additions**

- Games make no network requests, except an image or program download the person agreed to.
- What's stored in progress.
- Where run folders are.

---

### 7.5 Level format and authoring

**Format: TOML.** It's in the standard library, Athena already uses it for themes, it handles multi-line text, and it avoids a dependency. PyYAML (3 MB) stays out of games.

**Layout**

```
levels/git/subject.toml                    title, order, needs, install hints, chapters
levels/git/01-basics/040-wrong-branch.toml
```

Adding a subject means adding a folder. Adding a level means adding a file.

**A complete level**

```toml
format = 1
id = "git/wrong-branch"
revision = 1
title = "Move a commit to the right branch"
chapter = "basics"
order = 40
backend = "workspace"
needs = ["git>=2.30"]
teaches = ["branch", "reset", "reflog"]

goal = "The login commit should be on feature/login. main should end at 'Add shop name'."
brief = """
You added the login page, then noticed you were on main. Nobody has pulled yet,
so this is easy to fix. Your work is in the folder called shop.
"""

[setup]
cwd = "shop"
script = """
git init -q shop
cd shop
git add name.txt
git commit -qm 'Add shop name'
git add login.txt
git commit -qm 'Add login page'
"""

[[setup.files]]
path = "shop/name.txt"
text = "The Corner Shop\n"

[[setup.files]]
path = "shop/login.txt"
text = "Log in here\n"

[[checks]]
type = "git.branch_top_subject"
repo = "shop"
branch = "main"
subject = "Add shop name"

[[checks]]
type = "git.branch_top_subject"
repo = "shop"
branch = "feature/login"
subject = "Add login page"

[[checks]]
type = "git.file_at"
repo = "shop"
ref = "main"
path = "login.txt"
exists = false

[[checks]]
type = "git.clean"
repo = "shop"

[[feedback]]
when = { type = "git.branch_exists", repo = "shop", branch = "feature/login" }
unless = { type = "git.branch_top_subject", repo = "shop", branch = "main", subject = "Add shop name" }
says = "feature/login exists now, but main still has the login commit. Move main back one."

[[feedback]]
when = { type = "git.branch_top_subject", repo = "shop", branch = "main", subject = "Add shop name" }
unless = { type = "git.branch_exists", repo = "shop", branch = "feature/login" }
says = "main looks right, but no branch has the login commit now. It isn't gone: try git reflog."

[hints]
steps = [
  "A branch is just a name pointing at a commit. You need one new name here, and main needs to point somewhere else.",
  "Make the new branch first, so the commit keeps a name. Then look at git reset.",
  "git branch feature/login, then git reset --hard HEAD~1",
]

[[solutions]]
why = "Name the commit, then move main back."
run = ["git branch feature/login", "git reset --hard HEAD~1"]

[[solutions]]
why = "Do it from the new branch, without moving your files more than needed."
run = ["git switch -c feature/login", "git branch -f main HEAD~1"]

[[not_solutions]]
why = "The branch alone leaves main wrong."
run = ["git branch feature/login"]
expect_says = "main still has the login commit"

[[not_solutions]]
why = "Resetting first loses the name, though the commit can be recovered."
run = ["git reset --hard HEAD~1"]
expect_says = "try git reflog"

[explain]
what_changed = "main moved back one commit. The login commit didn't change: it now has the name feature/login."
bites = "reset --hard throws away uncommitted changes in tracked files. Check git status first."
links = ["git-branching-basics"]
```

**Rules of the format**

- **Setup:** `[[setup.files]]` first, then an optional script in the sandbox. The engine fixes `GIT_AUTHOR_DATE`, `GIT_COMMITTER_DATE`, `TZ`, `LC_ALL` and the git identity during setup, so hashes and output stay repeatable.
- **Checks:** all must pass. `any`, `not` and `when`/`unless` exist for logic.
- **Check types:** small modules in the games engine, each mapping to a fixed argv template. Parameters are validated by type or pattern, never pasted into a shell string, and run through the check sandbox.
  - `git.*`: branch_exists, branch_top_subject, current_branch, commit_count, file_at, clean, is_ancestor, stash_count, no_conflict
  - `file.*`: exists, absent, contains, equals, mode, is_symlink
  - `answer`
  - `cmd`: argv plus expected output or exit code
  - `script`: a bash script that exits 0
  - `net.*`: for `netlab`
  - `container.*`, `kube.*`
- **New check type:** a small code change, and the only game addition that isn't data.
- **`answer` levels:** a `[setup]` script writes the answer to a file only checks can read.

**Validation and tests**

`tests/games/test_levels.py` is parametrised over every level found in any installed part:

1. **Schema:** loads, has a unique `id`, the folder matches, chapter exists, check types known, text limits, no escape sequences.
2. **Doing nothing fails:** setup, then checks, must not pass.
3. **Every `[[solutions]]` solves it:** at least one required, two recommended.
4. **Every `[[not_solutions]]` fails**, and shows its `expect_says` text.
5. **Reset works:** solve, reset, and it fails again.
6. **Repeatable:** a second run gives the same result.
7. **Flag coverage:** every flag in every solution has a note in flag data or sits on an explicit list, following plan 4.11.
8. **Text:** at least three hint steps, no hype words, links load via the same check as existing links.

Solutions run as plain non-interactive scripts in the lab sandbox, with no pty. One pty end-to-end test runs per backend: send keys, see the solved message, Ctrl-C works.

- **CI must not skip these silently.** Set `ATHENA_REQUIRE_SANDBOX=1`, so a missing sandbox fails the run rather than skipping it. There are already 21 lines mentioning `sandbox.available` or `skipif` in the tests, so this has to be explicit. Ubuntu runners may also need the AppArmor restriction lifted. I couldn't verify that.
- `workspace` and `netlab` levels run on every push, in parallel. Estimate about 170 ms each, so roughly a minute for 300 levels.
- `container` and `cluster` run on a schedule and on change, with a marker.

**Authors' tools**

- `athena games verify PATH` runs all of the above on a level or pack. It's the same code as the test.
- `athena games new SUBJECT/NAME` writes a starter file, refusing to overwrite.

**User levels.** These live in `~/.config/athena/games/<subject>/`, like recipes. A new folder is a new subject, and a level with the same `id` as a shipped one replaces it, the way a recipe copy does. They're listed as "yours". Progress uses the `id`, so update conflicts don't arise. If a shipped level's `revision` changes, a saved run offers a reset rather than guessing.

---

### 7.6 User experience

**CLI**

```
athena games                     subjects with plain counts, and what to do next
athena games list [SUBJECT]      levels, marked done, available, or needs a program
athena games play [ID|SUBJECT]   start or resume. With a subject, the next unsolved
athena games show ID             the goal and brief, without starting
athena games check ID            check a saved run from outside it
athena games hint ID [--step N]  a hint from outside the lab
athena games solution ID         the solution, on request
athena games reset ID            throw away a run and start fresh
athena games forget [SUBJECT|--all]   clear progress, after asking
athena games clean               delete every saved run folder
athena games needs [SUBJECT]     what's missing, and the command to install it
athena games get SUBJECT         download images or programs, after showing size and asking
athena games verify PATH         for authors
athena games new SUBJECT/NAME    for authors
```

**Inside a lab**

Everything is under one word, because `reset`, `check` and `hint` could clash with commands being taught, and `reset` is a real program.

```
[git 4/30 wrong-branch] shop (main) $ game hint
```

Verbs: `game goal`, `game brief`, `game hint`, `game check`, `game answer VALUE`, `game solution`, `game reset`, `game next`, `game quit`. Plain `exit` also leaves and keeps the run.

**Where a level runs: the learner's own terminal, always**

| Option | Verdict |
|---|---|
| Embedded terminal in a TUI split pane | **Rejected.** Needs a terminal emulator dependency, a large widget, and fiddly key handling. `vim`, `less` and `git rebase -i` would suffer |
| A new terminal window | **Rejected.** No portable way to open one |
| Hand the whole terminal over from the TUI | **Chosen.** `App.suspend()` exists in the installed Textual 8.2.8. Athena leaves the screen, runs the lab, and comes back when it ends |
| tmux split | Later and optional, as `athena games watch` in a spare pane, like `athena assist`. tmux can't be assumed |

The learner gets a real terminal, and full-screen programs work. If the terminal can't suspend, Athena prints the command to run instead.

**TUI page.** The `Games` page appears in the sidebar automatically, through a normal `Tool` with a pane.

- Left: subjects and levels.
- Right: the goal and brief, what it needs, and an explanation for solved levels.
- Setup runs in a worker thread, so the UI doesn't freeze. Suspending happens on the main thread.

**Footer.** The page's visible keys are `Enter Play`, `r Reset`, `e Explain`. `q Quit` must stay visible at 100 columns, with `A Assistant` already there. Everything else is `show=False` and mentioned on the page: `s` solution, `h` hint, `n` next. Add a case in the style of `tests/test_shell.py`.

**Progress**

- **File:** `~/.local/share/athena/games/progress.json`, mode 0600, atomic writes, with a format version.
- **Stored per level:** date solved (day only), hints used, revision. **Never commands.**
- **Runs:** in `~/.cache/athena/games/run/<id>/`, mode 0700. Cache means a person can delete it and only lose a current attempt.
- **Resuming:** files stay on exit and `play` continues. Processes don't survive, so `netlab` and `cluster` restart services through a level's `[setup].boot` script. A run is removed once solved, unless `--keep` is passed. Unsolved runs older than 30 days are removed the next time games start.
- **Reset:** `reset` clears a run, `forget` clears progress and asks first, `clean` clears all runs. None touch user levels.

**`--json`, following plan section 3**

Uses the existing `contract.Report`, with `tool="games"`.

| Command | What it reports |
|---|---|
| `list`, `show` | One finding per level. `rule` is `games.git.wrong-branch`, severity `info`. `checks` shows `skipped` with `reason: missing_program` when a program is absent |
| `check` | One `Check` per level condition, `ran` with the outcome. `status` is `ok` when solved, `partial` otherwise, with feedback text in `detail` |
| `hint` | Only the steps asked for. Solutions appear only with `solution --json` |

- Stdout is valid JSON even on failure.
- Exit code 5 (`EXIT_MISSING_CAPABILITY`) when bubblewrap or a backend is missing.
- Text from user packs sets `contains_external_text`.
- The Report's `capabilities` gain `podman` and `cluster`.

An AI reading this can tutor a learner, because the goal, feedback and state are all there. It doesn't play: `play` needs a tty and a person.

---

### 7.7 Modularity and selective install

#### 7.7.1 The recommendation

**One git repository, set up as a uv workspace. One distribution per part. The core keeps the name `athena` at the repo root, and each part is an extra on it. Parts ship their code into shared `athena.*` folders and are found by scanning those folders.**

```sh
uv tool install '.[games]'          # just games
uv tool install '.[ctf]'            # just CTF
uv tool install '.[linux,games]'    # Linux and games
uv tool install '.[all]'            # everything
uv tool install '.[all,snip]'       # everything, with screen snipping
```

So users get the extras syntax, developers get real separation, and `core/update.py` barely changes.

**Options compared**

| | A. Extras on one package | B. Core + separate distributions via entry points | C. uv workspace (B's layout) | D. Downloaded at runtime | **Recommended: C with extras and folder discovery** |
|---|---|---|---|---|---|
| Code absent from a games-only install | **No.** Extras gate dependencies, not files | Yes | Yes | Yes | **Yes** |
| Dependencies skipped | Yes, 18.1 MB vs 46 MB | Yes | Yes | **No clean way** | **Yes** |
| Startup cost | None | **About 40 ms per command** | Depends | Path handling | **None:** directory scan |
| `update.py` | Same | Env name or receipt changes | Same | Rewrite | **Receipt shape unchanged (measured)** |
| Test each part alone | No | Hard | `uv sync --package X` | No | **Yes, measured** |
| Import paths kept | Yes | Usually renamed | Depends | Custom | **Yes:** `athena.tools.ctf` stays, 193 reference lines untouched (105 in tests, 88 in src) |
| Fits decision 10, no in-process plugins | Yes | **Advertises a plugin door** | Depends | **No** | **Yes** |
| Release work | One thing | Many | Many, but one lock and one command | A whole package manager | Several `pyproject.toml` files, one lock, one version |
| Trust | Normal | Normal | Normal | **Bad:** running downloaded Python with full rights | Normal |

**Why not each**

- **A alone** fails the owner's stated need: `flags.py` would still ship in a games install. It's tempting, because disk use is mostly dependencies. A setting that hides pages plus extras would give most of the visible benefit for little work. I'd take that if the owner cares only about clutter, but the request is specifically that the code doesn't ship.
- **B alone** works, and is the conventional answer. It costs 40 ms per command against a 130 ms target, and invites third-party in-process code, which decision 10 says no to before 1.0. Keep it as the route if that decision changes.
- **D** reinvents pip, and can't install Pillow properly.
- **Data packs** can still be fetched later, as data.

**What this costs.** About six `pyproject.toml` files, moving folders, a workspace-aware CI, and `extend_path` in `athena/__init__.py`, `athena/tools/__init__.py`, `athena/domains/__init__.py` and `athena/parts/__init__.py`. That stdlib helper is unusual today, though it worked in the test. For one developer that's real work. uv also can't stop one member importing another's undeclared dependency, per its docs, so the alone-environment tests matter (7.7.8).

#### 7.7.2 The parts

| Part | Distribution | Tools | Domains and data | Third-party dependencies | Code |
|---|---|---|---|---|---|
| **core** | `athena` | none, or `recipes` | shell, TUI, contract, safety, sandbox, settings, sanitize, update, parts, assist and recipe engines, flag-note and lesson engines | typer, rich, textual | About 270 KiB |
| **ctf** | `athena-ctf` | `ctf`, `steg`, `decode`, `web`, `wordlists` | `flags`, `layers`, `media`, `context_words`, `wordlists`, ranking, `writeup`, `progress`, recipes, lessons, `brief_hints`, wordlist catalogue | pyyaml, pillow, httpx | About 320 KiB |
| **osint** | `athena-osint` | `osint`, `indicators` | Its settings and data | httpx, pyyaml | About 100 KiB |
| **screen** | `athena-screen` | `screen` | | pillow, pytesseract, zxing-cpp, jeepney; extra `snip` adds pyside6 | About 36 KiB |
| **linux** | `athena-linux` | `system`, later `packages`, `services`, `cmd`, `tips`, `overview`, `background` | `domains/system`, later `packages`, `cli` | none | About 17 KiB today |
| **games** | `athena-games` | `games` | Engine, levels, its flag notes | none | New |

**`web` and `decode` stay in `ctf`.** Both import `core.flags`, `decode` through `core.layers`, and `web` also uses `core.wordlists`. Splitting them now would mean a second shared layer for no user demand. Revisit if someone wants Decode alone.

**`recipes` stays in core**, because users' recipe folders become sections with no part installed. Its CTF bits (`{wordlist:}`, `{context}`) are supplied by the `ctf` part.

**Install sizes (dependencies)**

| Install | Dependencies | Note |
|---|---|---|
| Games only | 18.1 MB | Same for Linux only |
| CTF only | About 43.3 MB | |
| No CTF, no Screen | About 22.9 MB | |
| No CTF, keep Screen and OSINT | About 46 MB | Saves only about 320 KiB of code |
| Everything | 46.0 MB | Plus 251 MB with `snip` |

#### 7.7.3 Discovery and what a part declares

**Folders**

```
pyproject.toml                  # name "athena": core, extras, workspace root
src/athena/{__init__,cli,manual,assist_cli}.py
src/athena/{contract,safety,core,tui}/
src/athena/{tools,domains,parts}/__init__.py     # all using extend_path
src/athena/data/parts.json                       # catalogue of first-party parts
tests/                                           # core's own tests
packages/games/pyproject.toml
packages/games/src/athena/tools/games/...
packages/games/src/athena/parts/games/__init__.py     # PART
packages/games/src/athena/parts/games/levels/git/...
packages/games/src/athena/parts/games/flag_notes.json
packages/games/tests/
packages/ctf/...
```

A part must not ship `athena/__init__.py` or `athena/tools/__init__.py`. If it does, two wheels own the same file, and an architecture test stops it.

**`core/registry.py`.** `discover()` keeps working as it does today. It already walks `package.__path__`, and with `extend_path` that includes every part. All of `tests/test_registry.py` should pass unchanged, including the `discover("fake_tools_...")` tests. It gains a sibling:

```python
@dataclass(frozen=True)
class Part:
    name: str  # Must match its folder. Also the extra's name.
    title: str
    summary: str
    api: int  # Must equal core's PART_API.
    root: Path  # Folder with lessons.json, recipes/, levels/ and so on.
    requires: tuple[str, ...] = ()  # Other parts. Data links only, never imports.
    tools: tuple[str, ...] = ()  # Tool folders it owns.
    domains: tuple[Domain, ...] = ()  # Plan 2.2's hooks.
    commands: Callable[[typer.Typer], None] | None = None  # Top-level ones, like writeup.
    placeholders: Mapping[str, Callable] = {}  # {wordlist:x}, {context}
    sandbox_binds: Callable[[], list[tuple[str, str]]] | None = None  # /wordlists
    on_command: Callable | None = None  # Assist handlers.


def discover_parts() -> PartDiscovery: ...  # Same shape as Discovery, with failures.
```

**Data is by convention.** If the file exists under `root`, the engine merges it:

- `lessons.json`, `learning.json`
- `flag_notes.json`
- `questions.json`, for `athena ask`
- `recipes/<section>/*.sh`
- `levels/<subject>/`

So `recipes.BUILTIN_DIR` becomes a list, and `flag_notes.DATA_FILE`, `learning.DATA_FILE` and `lessons` load from all parts. This replaces `data_dir`, `recipes_dir` and `flag_notes` in plan 2.2's `Domain`, which keeps its code hooks.

**Merge rules.** Same flag with different meanings is a failing test in the full environment. At runtime the first part alphabetically wins, and `doctor --self` lists it. Lesson IDs are unique across parts.

**Adding a part:** one folder under `packages/`, one `pyproject.toml`, one extra in the root, and one catalogue entry. **No shell code changes.** The catalogue entry is optional for the part to work, and only needed to advertise it when it's absent.

**Adding a game:** one `.toml` in a subject folder. Nothing else.

**A part that fails** to load, or whose `api` differs, joins `Discovery.failures`, and the rest still run. That's the existing promise.

#### 7.7.4 When a part isn't installed

`src/athena/data/parts.json` lists each first-party part's title, summary, tools, the extra's name, and a few plain-English topics. Core carries about 30 phrases per part. It adds no code.

| Where | What the user sees |
|---|---|
| `athena ctf analyze x` | `CTF isn't installed. To add it: athena install ctf`. Exit 5, or the JSON envelope with `reason: part_not_installed`. Handled in `_App.__call__` before building, so no Typer error and no cost |
| `athena --help` | Installed tools in full, then one line: "Also available: CTF, OSINT, Screen (athena parts)". `ROOT_HELP`, `ROOT_EPILOG`, `TUI_KEYS` and `FILES` are built from what's there, per plan 2.5 |
| `athena` with nothing installed | The welcome page, saying what parts exist and the command. No crash |
| TUI sidebar | Only what's installed, with no greyed-out rows. A small Parts entry lists the rest with the command to copy |
| `athena ask "what is a buffer overflow"` | "That's covered by the CTF part, which isn't installed. To add it: athena install ctf." Matched on catalogue phrases only, without pretending to answer |
| Lessons linking across parts | Links are written `ctf:git-exposure`. If absent: "(in the CTF part)". Never a dead link |
| `athena explain` | Lists what's there and gains `--json` per plan 4.6. Unknown topics also check the catalogue |
| Assist ideas | Come from each part's `on_command`, so absent parts add nothing. CTF advice stops appearing for ordinary `curl` or `git clone`, as plan 4.4 wanted |
| Suggestions | Filtered if `tool` is absent. `_send_to_tool` at `tui/app.py:302-305` already handles the fallback |
| User recipes using `{wordlist:x}` with no CTF part | Skipped, with a line naming the part |
| A folder like `~/.config/athena/recipes/ctf/` after `remove ctf` | Still there, and becomes a plain recipe section (`RecipePane`), which already handles this case. Never deleted |

No part ever pushes itself: no "try CTF!" lines. Absent parts are mentioned only when someone asks for something a part does, or looks at help.

#### 7.7.5 `athena install`, `remove`, `parts`

```
athena parts [--json]         installed and available, version, what each one contains
athena install games [ctf]    add parts
athena remove ctf             remove a part. Your files stay
```

**How it works.** It reads the same receipt as `find_source`, shows the exact command, asks (`--yes` skips), and runs it:

```
uv tool install --force '/home/you/athena[snip,games]'
```

This is `updater.reinstall` with a changed extras tuple, so `core/update.py` gains only about 30 lines: `with_parts`, `without_parts`, and dependency checks. The trial confirmed adding, removing and replacing from a live process.

**Is it better than documented commands?** Yes, but by a small margin. Documented commands alone mean people must remember their whole extras list, because leaving one out removes that part. That's the real value: `install` adds to what's there.

- **Keep both.** Every command shows the `uv` line, and the README documents the plain commands.
- **CLI only.** The TUI shows the command to copy. While a running TUI might survive its environment being replaced (measured for a plain process), later lazy imports would fail. The CLI prints "Installed" and exits at once.
- **`remove ctf`** refuses if another part `requires` it, and refuses `core`. It lists what stays: recipes, wordlists, history, and progress under `~/.config/athena` and `~/.local/share/athena`. It prints the folders so a person can delete them. It offers no `--purge`, to keep the "never touch a user's files" rule simple.
- **Not installed with `uv tool` from a checkout:** it prints the right command, as `update` does now. A `uv run` checkout gets `uv sync --extra games`.

**Migration trap.** The old `update` code runs with the old receipt: `extras = ["snip"]`, or none.

- **Receipts with `snip`:** after the split, `.[snip]` must keep meaning everything, or the CTF tool silently vanishes on update. So `snip` remains defined as all parts plus snipping. `all,snip` is the new documented form.
- **Bare receipts** (`uv tool install .`) become core only. On next start Athena sees no parts, explains why, and says `athena install all`. Their data is untouched.
- **New default:** `uv tool install .` gives only the shell. The README's install line changes to `.[all]`. That's decision 30.

**PyPI.** The name `athena` is taken by an unrelated Hadoop tool, version 0.8.0, checked on PyPI. It doesn't block a checkout-based install, but publishing would need another distribution name, while the `athena` command and import can stay. Today's `find_source` also requires a checkout. See decision 33.

#### 7.7.6 What `core/` must lose

Measured blockers, in the order to fix them.

| # | Blocker | Fix |
|---|---|---|
| 1 | `sandbox.py:28` imports `wordlists`. `:291` binds it | `Part.sandbox_binds`. `sandbox` keeps a list of extra binds |
| 2 | `recipes.py:115,128,137,142,156` uses `wordlists` and `context_words` | `Part.placeholders`. Plan 2.5 already has this |
| 3 | `recipe_scan.py` uses `flags`, `next_steps`, `context_words`, `wordlists` (`:127,:265,:268,:425`) | `Domain.inspect_output`, plan 2.5. Guide-building by hook |
| 4 | `tui/app.py:15` imports `cli_assist` at module level (`:70`, `:239`), and so `recipe_scan`, `flags` and more | Split per plan 4.4. Engine in core, CTF handlers in the part |
| 5 | `cli.py` builds `assist_cli`, which imports `cli_assist`, `report` | Same split. `report` gets a hook for flag-specific printing |
| 6 | `report.py:79-80,97,110-123,162,202,207` calls `next_steps` | `engine` render keeps summary logic. `_print_flags` and titles move out, per plan 2.5 |
| 7 | `tui/analysis.py` uses `progress`, `writeup`, `next_steps`, `recipe_scan`. Also `tui/recipes_ui.py` | Stays in core as a generic page, with hooks for flag-specific parts. Save and write-up keys appear only when a part offers them |
| 8 | `cli.py`'s `writeup` command, and `explain`'s CTF wording | `Part.commands` adds `writeup`. `explain` becomes general |
| 9 | `cli_assist.py:35,165,207,391,400,642` hardcodes `ctf` and `steg` | Parts declare sections |
| 10 | `learning.py` `_TOPICS`, `_CATEGORIES` | Regex table moves to CTF, loaded by hook |
| 11 | Data: `lessons.json`, `learning.json`, `brief_hints.json`, `wordlists.json`, `flag_notes.json`, `recipes/` | Split per part |
| 12 | Text: `ROOT_HELP`, `ROOT_EPILOG`, `TAGLINE`, `manual.py`, `pyproject` description | Built from parts |
| 13 | `tests/conftest.py` patches `recipes.BUILTIN_DIR` | Stays, but as a list. Fixture shared through `athena/testing.py` |

**Modules that move to `athena-ctf`:** `flags`, `layers`, `media`, `context_words`, `wordlists`, `next_steps` (CTF half), `writeup`, `progress` (see below), plus the CTF half of `cli_assist` and `report`.

**`progress.py` is the one to think about.** Plan 2.4 sends it to `engine`, and `tui/analysis.py` uses it. Today it requires PyYAML, which would put PyYAML in core. Keep the YAML side with the CTF part, behind a hook on the analysis page.

**How this lines up with `docs/plan.md`**

| Plan section | Change |
|---|---|
| 2.1 Layers | **Rules kept, folders simplified.** `contract`, `safety`, `domains` and `tools` stand. **The `host` and `engine` renames are dropped.** `core/` keeps that name. They would churn 68 test import lines for no install benefit. If renames are ever wanted, Phase 12 can do them. `tools/` keeps its import path, and its folder moves |
| 2.2 Domain | Kept for hooks. Data fields move to `Part`, by convention |
| 2.3 Import rules | Kept, with `core` standing in for `host` and `engine`. Adds: parts import only core, and never each other |
| 2.4 Table | Its CTF rows stand, as `athena.domains.ctf` in the part. **Its neutral rows stop being moves** |
| 2.4 Shims | **Dropped for CTF modules.** A shim in core would be CTF in core. Rewrite imports in one commit per module. Only Athena's own code imports them |
| 2.5 Leaks | Done as listed. Fixes for title matching can stay at Phase 4 |

**Phase 5 must split, and the first half moves earlier.**

- **M2 (the first half of Phase 5, about 1,500-2,500 lines):** blockers 1 to 13, using the current titles and regexes as they are, only moved. Goes before Phase 4.
- **Phase 5b (the second half, about 500-1,000 lines):** `rule`-keyed ranking, finishing `Domain` and `Tool.domain`, grouped sidebar, once Phase 4 gives `rule` everywhere.

The reasons to go early:

- Every later phase (6, 6b, 6c, 7, 8) adds code. Written before the split, it lands in the wrong place and must move later.
- Phase 4 rewrites the same 167 finding sites, and it's easier when the CTF code has already moved.
- It no longer depends on Phase 4. Moving matching code isn't blocked by the fact that it still matches titles.

The cost is that CTF title regexes stay a bit longer, in their new home.

#### 7.7.7 Versioning

- **One version for everything,** in lockstep, set in one place. Every member pins `athena == X.Y.Z`, and the root extras pin the parts the same way. A test checks all `pyproject.toml` files and `athena.__version__` agree, since `__version__` was just added separately.
- **Why not independent versions:** one author, one checkout, one `git pull`. Independent versions add a compatibility matrix nobody needs.
- **`PART_API`:** an integer in core, raised when `Part` or `Domain` change incompatibly. It guards a part left over from another install, and any later third-party part. A mismatch gives a load failure with a plain message.
- **Stored files:** existing `FORMAT_VERSION` loading stays with whichever part owns the file.
- **Workspace limit:** one lock and one `requires-python`, per uv's docs. Both are fine, since all parts share Python 3.13 to 3.15.

#### 7.7.8 Proving each part works alone

**The matrix idea, tested against today's tests.** 60 test files.

- **Fit cleanly (29):** `tests/tools/*` and `tests/domains/*` are already organised by tool. They move with their part.
- **Core-clean, no CTF or tool imports (about 12):** `test_browser`, `test_clipboard_watch`, `test_paths`, `test_sanitize`, `test_terminal`, `test_shell`, `test_widgets`, `test_assistant`, `test_registry`, `test_architecture`, and others. `test_shell` and `test_registry` already use fake tools, which is the model to copy.
- **Mixed (about 19), and the real work.** Tests under `tests/core/` often test CTF behaviour.

| File | Goes to |
|---|---|
| `test_challenges`, `test_helpfulness`, `test_scan_speed`, `test_no_empty_findings`, `core/test_report`, `core/test_layers`, `core/test_flags_equivalence`, `core/test_wordlists`, `core/test_progress`, `scripts/trial.py` | `packages/ctf/tests` |
| `core/test_recipe_scan`, `core/test_recipes`, `test_recipes_cli`, `test_recipes_ui`, `core/test_cli_assist`, `test_assist_cli`, `test_assist_ui`, `core/test_flag_notes` | Split: engine parts stay with fakes, CTF parts move |
| `core/test_isolated`, `test_themes`, `test_manual` | Stay, with their `ctf` or `web` import replaced by a fake target. For example, `test_manual` checks `ctf analyze --help` |
| `test_cli_compat` | See below |

So a pure matrix would have failed immediately today. It only works after this sorting. Budget it in M2 and M3.

**`test_cli_compat`** walks the whole CLI against `tests/cli_tree.json`, and would fail on any partial install. Split its entries by root command. The current counts are osint 13, recipes 11, web 7, wordlists 7, assist 5, screen 4, ctf 3, decode 2, indicators 2, steg 2, plus `explain`, `update`, `writeup`. Each part checks its own slice, and the "everything" job checks the union, so `athena ctf ...` still can't quietly lose a flag.

**The CI jobs**

| Job | What it does | Runs |
|---|---|---|
| **Everything** | `uv sync --all-extras`, full suite, `trial.py`. On Python 3.13, 3.14, 3.15 | Every push |
| **Core alone** | `uv sync` with no extras. Core tests, `athena --help`, TUI starts, and asserts no part modules load | Every push, one Python |
| **Each part alone** | `uv sync --package athena-X`, that part's tests plus the contract tests | Every push, one Python, matrix of 5 |
| **Built wheels** | `uv build --all-packages`, fresh venv, install one wheel plus core, run `athena parts --json` and smoke commands | Every push, one Python, matrix of 5 |
| **Slow levels** | `container` and `cluster` | Scheduled and on change |

The wheel job matters, because editable environments hide missing data files. Member-level dev groups need checking in the first spike.

**A shared part test kit**

`src/athena/testing.py` holds checks each part runs on itself:

- the manifest is valid
- the tools it owns exist
- data files parse
- learning links meet the rules
- every finding explains itself
- no AI libraries
- the footer shows `q Quit` on its pages

#### 7.7.9 Architecture tests that keep it true

Added to `tests/test_architecture.py`, using the existing `imported_modules` helper:

1. **Core has no CTF.** With `flags`, `layers`, `wordlists` and others blocked at import, `tui.app`, `cli`, `build_app(discover())` and `AthenaApp` still work. This is my experiment as a test. **It works before any file moves**, so M2 can use it from its first commit.
2. `core`, `tui` and `cli.py` import no `athena.tools.*` (exists) and no `athena.domains.*`, `athena.parts.*`.
3. **Parts never import each other.** Each file's imports stay in its own folders plus core.
4. Every tool and domain folder belongs to exactly one part. `Part.tools` matches, and `TOOL.name` matches its folder, as today.
5. **No part ships `athena/__init__.py` or a shared `__init__.py`.** Checked by reading each part's folder and built wheel.
6. **Declared dependencies match imports.** Third-party imports in a part must be in that part's `pyproject.toml`. Core's list is exactly typer, rich, textual. A part can't lean on another's dependency.
7. All versions agree, and `api` matches.
8. Every first-party part is in `parts.json`, and each extra in the root matches a member, and vice versa.
9. **Importing `athena.cli` must not import any tool's CLI module**, keeping Phase 3's gain. And no `importlib.metadata` at import time.
10. **Games engine:** imports only `core.tool`, `core.sandbox`, `core.sanitize`, `core.settings`, `core.flag_notes`, `contract`, `tui.pane`, and `tui.widgets`. This starts in G1, long before games becomes a part.
11. Sandbox: `run` and `worker_prefix` keep `--new-session` and no extra writable binds.
12. No level check type uses `subprocess` directly. All go through the lab runner.
13. Existing AI-library and domain rules carry on unchanged.

---

### 7.8 Phases

Sizes are lines changed, a rough judgement. Each phase ends with `uv run pytest -q`, ruff and `scripts/trial.py` passing.

**Should the thin slice wait for modularity? No.** Games is a leaf: a normal tool using a few core modules. Shipping it first delivers value, proves the format on real levels, and gives the extraction a low-risk pilot. It's written to stay separable from day one through test 10.

**New order against `docs/plan.md`**

```
0, 1, 2, 3 (done)
-> G1 git slice -> G2 TUI and more levels
-> M1 part seam -> M2 CTF out of core (first half of Phase 5)
-> M3 workspace and install commands
-> 4 contract -> 5b rest of domains
-> G3 more subjects and packs (can overlap)
-> 6, 6b, 6c, 7, 8, 9, 10, 11 as planned, now writing into parts
-> G4 containers, G5 cluster, each only after its spike
-> 12 release -> 13
```

| Phase | What | Size | Risks | Done when |
|---|---|---|---|---|
| **G1: Git slice** | `core/sandbox.py` gains `lab_arguments()`. Lab runner: pty proxy, FIFOs, prompt hook, check sandbox. TOML loader and validator. `git.*` and `file.*` checks. `athena games list/play/check/hint/solution/reset/verify`. 8 git levels. New flag notes. Progress file. CLAUDE.md and README rule changes in the same commit | 1,500-2,200 plus data | Pty details on other terminals; resize handling; Konsole's keyboard protocol (`tui/app.py:117` shows it can surprise). Nested sandbox only measured on memory, not a disk folder. Only playable with bubblewrap | Every level passes 7.5's tests; a real person finishes the 8 levels without help |
| **G2: Page and levels** | TUI page, `suspend()`, `--json`, near-miss display, 30 git and 15 Linux levels, `games_detail` setting | 800-1,200 plus data | Footer at 100 columns; level writing takes longer than the code | Footer test; JSON test; level tests |
| **M1: Part seam** | `core/parts.py`, `Part`, `discover_parts`, data merging, `parts.json`, `athena parts`, not-installed messages. All in one package, no moves. `extend_path` in the shared `__init__.py` files. First: spike hatchling members without `__init__.py`, editable mode and dev groups | 500-800 | Merging changes lesson or recipe order | Existing tests unchanged; test 9 |
| **M2: CTF out of core (first half of Phase 5)** | Blockers 1-13 from 7.7.6, in small commits, with the import-blocking test from the first commit and growing. Sort the mixed tests | 1,500-2,500, mostly moves | Largest risk here. The tuned `cli_assist` split (keep `Session` and limits), monkeypatches in tests, old progress files, recipe behaviour. Must finish other assist work first | Test 1 passes; `tests/test_cli_compat.py` and `test_challenges` unchanged; `trial.py` not lower |
| **M3: Workspace and install** | Move parts to `packages/*`: **games first as the pilot**, then linux, screen, osint, ctf last. Root extras. `athena install/remove`. CI jobs. README install section. Migration messages | 800-1,200, mostly moves | Wheels missing data; `snip` and bare receipts; `uv` behaviour with real dependencies; CI time | All five alone jobs and wheel jobs green; a real upgrade from an old receipt tried by hand |
| **4: Contract** | As planned, per part | 1,500-2,500 | As planned | As planned |
| **5b: Rest of domains** | Plan's Phase 5 minus M2: `rule`-keyed ranking, `Tool.domain`, sidebar groups | 500-1,000 | Sidebar and footer room | As planned |
| **G3: More subjects** | `netlab` backend, regex, bash, SSH, networking, security, SQL, systemd. Community packs: user folder, trust notice, escape filter | 800-1,200 plus data | Nested namespaces on Ubuntu; DNS lab; checks inside the lab being weak | Level tests; `netlab` on CI, or an honest skip marker in CI docs |
| **G4: Containers** | **Spike first:** private store, service, socket, paths, pull, build, teardown, `:Z` handling, on Fedora and one other distro. Then backend and 15-20 levels | 800-1,200 plus data | Socket gap; podman versions; first-run download; leftover containers and storage | Spike notes in this plan; learner's own `podman images` and Docker unchanged after a test run |
| **G5: Cluster** | **Spike first:** binaries in bubblewrap, startup time, memory, teardown, `ulimit`, without network. Then backend and 15-20 levels, or fall back to `read` levels | 800-1,200 plus data | Download size; memory; KWOK version drift; a level misleading people because nothing truly runs | Pass or fail recorded. If memory is over about 2 GB or startup over about 30 s (my thresholds, to be argued with), reconsider |

**Fit with later phases**

- **Phase 6c (`athena ask`)** and **Phase 8 (flag notes):** read `questions.json` and `flag_notes.json` from parts, rather than a split in Phase 8.
- **Phase 9 and 10** go in `linux`.
- **Phase 12:** repositioning text is mostly generated by then. No shim removal is needed for CTF modules.
- **Plan's line that "`tools/` doesn't move":** the import path doesn't, and the commands don't. The folders do, in M3.

**The biggest risks overall**

1. M2's split of `cli_assist`, because it's tuned and central.
2. Writing good levels is real teaching work, and takes more time than the engine. 150 to 200 levels is a lot for one person, so ship fewer good ones.
3. The two spikes could fail. Containers and Kubernetes are the most requested subjects, and they're the least proven. Both fall back honestly to `read` levels.

**If time runs short:** do G1, G2, M1, M2 and M3. Then later subjects, one at a time. Those can ship any time, since they're data.

---

### 7.9 Open decisions

| # | Decision | My recommendation |
|---|---|---|
| 29 | Selective install mechanism | **uv workspace, one distribution per part, chosen through extras on `athena`, found by folder scan.** Entry points stay in reserve for third parties after 1.0 |
| 30 | What does a bare `uv tool install .` give? | **Core only**, with a clear welcome page, and the README saying `.[all]`. Matches how `.[games]` works. If first-run friction turns out bad, reconsider with `athena` as a meta package, at the cost of a receipt change |
| 31 | Decision 13 ("Install extras? Not yet") | **Replace it.** Boundaries are built for this now, in M1 to M3 |
| 32 | Decision 10 ("no in-process plugins before 1.0") | **Keep.** A third party could still add a folder to their own environment, since nothing can stop it. `athena parts` marks anything not in the catalogue as "not from Athena", and the API isn't promised stable |
| 33 | Publish to PyPI? | **Not yet.** Stay checkout-based. When it's time, pick a free name, since `athena` is taken, and teach `core/update.py` a second source |
| 34 | May Athena download programs, not just data? | **Yes, narrowly:** only in `games get`, pinned by SHA-256 from upstream releases, after showing size and asking, stored under cache, and only ever run in the sandbox. README must say so |
| 35 | Which Kubernetes approach? | **Real API server with KWOK, if the spike passes.** Tell learners nothing truly runs. kind later, optional, and never touching `~/.kube/config` |
| 36 | Which Docker approach? | **Rootless podman, private store, first-party levels only.** Never the learner's Docker daemon, even with a confirmation |
| 37 | Accept the podman socket gap for now? | **Yes, for first-party levels.** Say it in the docs. If it bothers you, the stronger nested-container design costs a large image |
| 38 | Level format | **TOML**, with no new dependency. Bash setup scripts in the sandbox, because declaring all of git in data isn't realistic |
| 39 | Simulators, ever? | **No simulated commands.** `read` levels and clearly labelled simulated pods are the only stand-ins |
| 40 | Should levels be locked until earlier ones are done? | **Never.** Recommended order only |
| 41 | Points, streaks, badges? | **None.** Plain counts. If it ever feels flat, add better levels, not rewards |
| 42 | Which shell in a lab? | **Always bash, without the user's rc files.** Predictable, and matches most docs. Learners using fish or zsh get a one-line note. Revisit only if asked |
| 43 | Check after every command, or only on request? | **After every command,** at about 20 ms. `game check` stays for detail, and a `games_autocheck` setting turns it off for people who want to keep going after the goal is met |
| 44 | Community packs in this version? | **Local folder only**, with a once-only notice. No `add URL`, no index and no sharing site. Revisit with real demand |
| 45 | Are lab commands kept? | **Only for the play's explanation, in the run folder.** Never in progress, never kept after the run ends. The README says so |
| 46 | Drop plan 2.1's `host` and `engine` folder renames? | **Yes.** They add churn with no install benefit. Keep the layer rules |
| 47 | Should Phase 5 split, with M1 to M3 before Phase 4? | **Yes.** It avoids writing Phases 6 to 8 into the wrong place. Cost: title-matching stays a little longer |
| 48 | Where do `decode` and `web` live? | **In `ctf`**, because both use its flag code. Split later only if someone asks for Decode alone |
| 49 | First additions beyond the four named subjects | **Regex, bash, SSH, networking and HTTP, security basics, SQL, then systemd with its limits stated.** Reject cloud, CI/CD and editor drills for now |
| 50 | Should users get a `games` part without a TUI dependency? | **No.** Textual is small compared with what's dropped, and keeping one core simplifies everything |

---

### Sources

- [KWOK: binary runtime](https://kwok.sigs.k8s.io/docs/user/kwokctl-platform-specific-binaries/)
- [KWOK: managing nodes and pods](https://kwok.sigs.k8s.io/docs/user/kwok-manage-nodes-and-pods/)
- [KWOK: logs](https://kwok.sigs.k8s.io/docs/user/logs-configuration/)
- [KWOK: exec](https://kwok.sigs.k8s.io/docs/user/exec-configuration/)
- [Introducing KWOK](https://kubernetes.io/blog/2023/03/01/introducing-kwok/)
- [kind: rootless](https://kind.sigs.k8s.io/docs/user/rootless/)
- [uv: workspaces](https://docs.astral.sh/uv/concepts/projects/workspaces/)
- [PyPI: athena](https://pypi.org/pypi/athena/json)
