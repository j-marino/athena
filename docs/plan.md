# Athena: plan to evolve it into a Linux power-user tool

This is the working plan, kept in the repo so it changes with the code. Measurements were taken on one Fedora machine, so read them as indications, not benchmarks.

**The call:** stay Python. "Starts at login" needs no resident process. Rust only enters for something that truly must stay resident, or under the other gates in 1.4.

**Progress:** Phases 0 to 3 are done on `linux-poweruser`.

**Measured after Phase 3, on the benchmark in `scripts/bench.py`:** the flag search went from 1,591 ms to 248 ms on 4 MiB (the plan's estimate of 590x was for two patterns alone, and the other steps remain), and `athena decode auto` from about 360 ms to about 120 ms. The bash hook went from about 900 µs to 30 µs per prompt.

**Owner's decisions so far:**
- Work happens on `linux-poweruser`, phase by phase.
- Starting at login is optional and off by default (decision 17).
- Tips read a terminal's commands when it closes, and only speak up for serious time saves or missed commands and flags. All of it can be turned off (4.10.7, which replaces the hourly learning in 4.9 and the tip thresholds in 4.10.3).
- Athena gives a general overview of the machine (4.12), and answers plain-English questions (4.13), without AI.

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
6. **No root and no resident process.** No setuid, polkit rule, system unit, or cached credentials. If a read needs root, the check reports `skipped: needs_root` and offers a command to run yourself. Optionally pipe it in: `sudo smartctl -j -H /dev/nvme0n1 | athena system ingest smart -`.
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
All of 4.12: `athena overview` and its sections, the trusted-network list, `ingest` for root-only data, rules that combine sections, redaction, and a TUI page. Depends on Phase 2's probes and Phase 6's findings pane, and on Phase 7 for "Staying current", which can arrive later.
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
