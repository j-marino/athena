# Tips: the program check, and the smaller pieces

Phase 10, items 1 and 2 of "3. Phase 10: tips" in `next-session.md`, plus `tips level`, `tips wrong`, `tips pause`, `--alternatives` and per-program skill. Witness-tested rewrites (`cp x{,.bak}`) and flag clusters were left alone on purpose. They wait for the owner's week of real use.

## The problem

`grep` in the owner's zsh is a shell function that runs ugrep, which rejects some GNU flags. So "grep -i is the same as grep --ignore-case" could be wrong for them. A tip must be refused when:

1. the name is an alias or a function in that shell, or a builtin, or
2. the program on PATH isn't the one the tip's manual describes, or
3. for an alias tip, a function of the same name hides the alias, or the alias has gone.

## Design

### Knowing what a name means in your shell: at exit, by builtins

The hook already wrote `alias` output to `$XDG_RUNTIME_DIR/athena-tips/aliases-PID` when the shell exits. Now it also writes the names of the shell's functions to `functions-PID` in the same place:

| Shell | Command (all builtins, no process) |
|---|---|
| bash | `declare -F` |
| zsh | `print -rl -- ${(k)functions}` (includes autoload stubs) |
| fish | `functions -n` (includes fish's own `grep`, `ls`, `kill` wrappers, and autoloadable ones) |

This happens in the **exit hook only**, never at a prompt, so the prompt hook starts no new process and costs nothing more. Both files sit in the 0700 runtime folder, are read in memory by `athena tips session-end`, and are deleted with the spool. With tips off, `session-end` deletes any `functions-*` file it finds, as it already did for `aliases-*`.

`tips.parse_shell(aliases, functions)` turns them into a `Shell`:

- `shadowed`: names that, typed in that terminal, didn't simply run the program of that name. That's every alias, including zsh's global (`-g`) and suffix aliases and ones whose body can't be parsed, every function, and fish's own wrappers. One exception: an alias that is only the same program plus `--color`/`--colour` options (Fedora's `alias grep='grep --color=auto'`) still means the program. Colour doesn't change what any other flag means. In fish, an alias like that is a function too, and it's let through the same way. Any other fish function, such as fish's own `grep` wrapper, stays shadowed. In bash and zsh a function always wins, even over a colour alias, because functions are looked up after alias expansion.
- `replaced`: aliases with a function of the same name, in bash and zsh. In fish every alias is a function, so this is never set for fish.
- `aliases`: the usable ones, as before. fish's `alias name 'value'` form is now read too, so fish users can get alias tips.

`ingest()` now takes that `Shell` instead of a bare alias dict:

- A command whose program is in `shadowed`, or is a builtin (`kill`, `echo`, `cd`, `printf`...), adds nothing to synonym, short-form or missed-flag counts. Shapes are still counted.
- An alias in `replaced` isn't counted as a missed alias.
- **A terminal with no function list teaches no tips at all.** That covers a `kill -9`'d terminal, an unreadable file (or a link), and the old hook. Only shapes count from it. Any unknown means no tip, as plan 4.10.6 says.
- Each terminal is judged by its own names. Before, aliases from all the spools in one `session-end` were merged, so one terminal's aliases could count against another's commands. That was a small bug, now fixed.

### What is stored (new)

Two new weekly-count tables in `store.json`, pruned with the rest after 13 weeks:

- `shadowed`: program name → weeks. **Only names that resolve on PATH** (the same rule that lets a program name into a shape), so a function called `deploy_acme_prod` never reaches the store.
- `unsure_alias`: alias name → weeks. **Only alias names already in `missed_alias`**, recorded when a later terminal didn't have that alias, or had a function hiding it.

No alias bodies, function bodies or other names are stored. `test_your_other_function_and_alias_names_are_never_kept` plants function and alias names and checks they don't reach the store.

A tip is refused while its program (or alias) has any count in these tables. That's strict for someone who uses both bash and zsh with different setups, since a zsh-only alias gets no tip for 13 weeks after one bash session. That's on purpose: the tip would be wrong in bash.

`gs` is an alias in many configs and also ghostscript. The two tables are kept apart, so `gs` being an alias refuses ghostscript tips, not the alias tip about `gs`.

### Knowing the binary: by reading its file, never running it

`tips.program_is(program)` resolves the name on PATH and follows links with `realpath`. Then it requires all of these:

- the real file's name is the expected one (`grep`, not `ugrep` or `busybox` linked as grep),
- it's a regular, executable file under 64 MiB, opened with `O_NOFOLLOW | O_NONBLOCK`,
- it starts with the ELF magic, so a wrapper script is refused,
- it contains each curated marker and none of the refusals (`IDENTITIES`):

| Program | Must contain | Must not contain |
|---|---|---|
| grep | `GNU grep` | `ugrep`, `BusyBox` |
| ls, cp, rm | `GNU coreutils` | `BusyBox`, `uutils` |
| tar | `GNU tar` | `bsdtar`, `libarchive`, `BusyBox` |
| curl | `libcurl` | `BusyBox` |
| journalctl | `systemd` | |
| git | `git version` | |
| rg (alternatives only) | `ripgrep` | |

I checked each marker against the real Fedora binaries (`test_each_identity_matches_the_real_program_here`). `rg` isn't installed here, so its marker is unverified. A wrong marker can only refuse, never wrongly allow.

**Why reading, not `--version`:** running a program to find out what it is means running whatever is first on PATH. That might be `~/.local/bin/grep`, or anything a user or an attacker put there. It also breaks the rule that nothing in tips starts a process, and plan 4.11's "never `--help`, which would run an unknown program". The sandbox wouldn't fix this: a binary's `--version` text is whatever it chooses to print, so it proves nothing a read doesn't. And `safety/probe.py` is a fixed list of system commands, not a place for arbitrary binaries. Reading needs no process, can't be fooled by a script (the ELF check), and runs in the one-shot `session-end` and in `athena tips`, never in the shell. `test_a_program_is_never_run_to_identify_it` checks this.

Only shortening tips (`serious_time_save`) need the identity check, because only they depend on a program's documentation. Missed-flag tips describe what you did, so they only need the name check. Identity is checked again every time tips are listed, and when the passive line is prepared.

Not handled: `hash -p /x grep` in bash, or `hash grep=/x` in zsh, which points a name at another file without an alias or function. That's rare, and noted as left. Versions aren't checked. These GNU synonyms have been stable for decades, so no entry needed a version.

### Outcomes aren't fooled by refusals

`settle_outcomes` marked a shown tip "acted on" once it stopped appearing. With refusals, a tip that's only hidden for a while would have been counted as acted on. So outcomes are now judged on `candidate_tips()` (before refusals), and `find_tips()` is `candidate_tips()` minus `refused()` and `suits()`.

## The smaller pieces

- **`athena tips level [new|regular|fluent|auto]`**, with per-program skill (`tips.skill`): `new` under 20 uses, `regular` from 20, `fluent` at 100+ uses with 6+ distinct known flags. These are starting guesses. Only shortening tips have a top level (`LEVEL_MAX`: `regular`), since someone fluent who types the long spelling probably means to. Missed-flag and alias tips show at every level. A level you set applies to every program. With no argument, it shows the level and the guess for each program.
- **`athena tips wrong ID`** mutes the tip and keeps `{id, line, day}` in `~/.config/athena/tips.json` under `wrong`, so `athena tips wrong` can list them to report. Nothing is sent. The line comes from the store, so it holds only program, flag and alias names and counts (tested with the planted secrets).
- **`athena tips pause 30m|2h|3d`** (at most 30 days) and **`athena tips resume`**. The end time, in epoch seconds, goes in `~/.config/athena/tips-pause`. The hook reads it with the `read` builtin, and only if the file exists. bash compares it with `$EPOCHSECONDS`, and zsh with `${(%):-%D{%s}}` (prompt expansion, no module, no process). If the time can't be read, the hook stays paused, since recording less is the safe mistake. **fish has no builtin clock**, so in fish a pause lasts until Athena removes an ended one, which happens at the next `session-end` or `athena tips`. The CLI says this. `tips off` also ends a pause. Tested in real bash, zsh and fish.
- **`athena tips --alternatives`**: on demand only, and never passive or a tip. There's one entry, `grep -r` → `rg`, shown after 8+ recursive greps, only if `rg` is installed, identified by reading, and not shadowed. It says "different tool... It behaves differently", and names the differences (hidden, binary and .gitignored files are skipped by default). Shapes now keep the short spellings from the synonyms table (`grep -r`, not `grep <flag>`), so this can be counted. They're documented flags, like the long ones that were already kept.

## Files

- `packages/linux/src/athena/domains/shell/tips.py`: identity, `parse_shell`, `Shell`, refusals, `candidate_tips`, skill and level, alternatives, pause, `mark_wrong`.
- `packages/linux/src/athena/tools/tips/cli.py`: `wrong`, `pause`, `resume`, `level`, `--alternatives`, the explanation for `tips on`, and `tips data` lists refused names.
- `src/athena/data/shell/athena.{bash,zsh,fish}`: exit hooks write function names, prompt hooks check the pause, and the header comment says both.
- `src/athena/core/terminal.py`: the docstring says the same.
- `tests/domains/test_tips.py`: about 65 new cases, including real-shell tests.
- `tests/test_json_output.py`: the four new commands are in `NO_JSON` as "one change".

## Left

- **The owner's week of real use** (plan Phase 10b/d). Nothing here has run on a real terminal outside tests.
- Re-checking an alias's body before showing its tip isn't possible without storing the body. If you change what `gl` does but keep the name, an old count can still say "your alias gl does what you typed" for up to 13 weeks. A fix that keeps the rule: forget `missed_alias` counts whenever a session's expansion for that name stops matching what was counted in the same session. That needs care, so it's not done.
- `hash -p` / `hash name=path` aren't seen.
- In fish, `ls`, `grep` and `kill` are always functions, so fish users get no tips for them. That's correct, but means very few fish tips.
- The bash prompt hook still starts a process at every prompt with tips on (`$(history 1)`, about 900 µs). That's unchanged here.
- `rg`'s marker (`ripgrep`) is unchecked on a real binary.
- Witness-tested rewrites and flag clusters (Phase 10c): not started, as asked.
- Existing users need `athena assist install` again for the new hook. Until then, their terminals have no function list and teach shapes only. That's safe, but silent. `athena assist status` could say the hook is older than this.

## Proposed README text (README is another agent's file)

In "Tips on your commands", after the paragraph "**What it keeps.**", add:

> **It checks a name means the program.** When a terminal closes, Athena also reads its aliases and the names of its functions, in memory, then deletes them. A tip is never about a name that means something else in your shell, like a `grep` that's really another tool. A tip about a shorter spelling also checks that the program on your PATH is the one its manual describes, by reading the program's file. It never runs it. Athena keeps only the names of installed programs that were aliases or functions lately, and never what an alias or function does.

Change the list of commands paragraph to:

> `athena tips data` shows everything it has kept, `athena tips forget` deletes some or all of it, `athena tips ignore ssh` never records a program, `athena tips pause 2h` records nothing for a while, and `athena tips off --purge` stops it and deletes everything. `athena tips wrong ID` mutes a tip that was wrong and keeps it, on your machine only, so you can report it. `athena tips level fluent` skips basic tips, and `athena tips --alternatives` names different tools for jobs you do often, saying how they differ. It needs the shell hook, so run `athena assist install` after turning it on, or after updating Athena.

In "What the hook sends, and when", after "...until that terminal closes.", add:

> When it closes, the hook also writes that terminal's aliases and function names there, for Athena to read and delete.

## Proposed CLAUDE.md text (another agent's file)

In the "Nothing runs a suggested command by itself" rule, change "Shapes are built from an allowlist, so arguments and what aliases do are never stored" to:

> Shapes are built from an allowlist, so arguments and what aliases do are never stored. At exit the hook also writes alias and function names there, using builtins only. Only names of installed programs, and alias names already counted, are kept. A program's identity is checked by reading its file, never by running it (`tips.program_is`).
