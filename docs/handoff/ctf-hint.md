# CTF ideas off by default, with a tip in challenge folders

## What changed

**CTF ideas start off.** A part's assist provider can set `ON_BY_DEFAULT = False`. The CTF part does (`packages/ctf/src/athena/domains/ctf/assist.py`). Linux ideas still start on.

**Choices made on purpose are kept.** Settings now hold two lists:
- `assist_ideas_off`: parts a person turned off (as before).
- `assist_ideas_on`: parts a person turned on. New.

A part is off if it's in the off list, or it starts off and isn't in the on list. `set_ideas` writes both lists.

Older settings files only had the off list, and back then every other part was on. So a file with `assist_ideas_off` but no `assist_ideas_on` keeps CTF on unless `ctf` is in the off list. The first `set_ideas` after that writes CTF into the on list, so it stays on. Someone who only ever turned Linux off therefore keeps CTF on too. That's the safe reading, since it's what they had. A settings file without `assist_ideas_off` (or no file at all) gets the new default.

**The tip.** While CTF ideas are off, a folder that looks like a challenge gets one tip, "Tip: CTF ideas could help here". It says why (the name it matched), gives `athena assist ideas ctf on`, and says how to stop the tip.
- Engine: `cli_assist.folder_hints(command, session)`. It's separate from `suggest`, so it never counts towards the 3-idea cap and never pushes out an idea. Each front end adds it last: the CLI prints it after the numbered ideas without a number, and the TUI adds it at the end of the list, where selecting it copies the command.
- Once per part and folder per assistant session (`Session.hinted`). A new `athena assist` or TUI session may say it once more.
- Its switch: `athena assist ideas ctf-hint off` (setting `assist_hints_off`, a list of parts). `athena assist ideas` lists `ctf-hint: on|off` under `ctf`. Any part whose provider has `folder_hint` gets a `PART-hint` switch, so this isn't special to CTF in core.

**"Looks like a challenge"** (`assist.folder_hint`, `assist.challenge_name`). Only names are read:
- the folder's own name and the two above it, stopping at your home folder (so a user called `ctf` doesn't make everything match),
- up to 200 entries inside, through `os.scandir`, with no `stat` and no file opened.

The word list is the ctf part's data, `packages/ctf/src/athena/parts/ctf/challenge_names.json`:
- `words` match one word of a name, split at anything that's not a letter or digit: ctf, challenge, chall, chal, pwn, crypto, forensics, stego, writeup and so on, plus the known flag prefixes from `flags.KNOWN_PREFIXES` (picoctf, htb, thm...).
- `whole_names` must be the whole name: just `rev`, so `prev`, `review`, `rev-parse` and `reverse.txt` don't count. I left out `re`, `misc` and `web`: they're ordinary folder names (`~/misc`, `project/web`).
- `extensions`: `.pcap`, `.pcapng`, `.elf`.
- A file called `flag`, or `flag` then digits or `.`, `_`, `-` (flag.txt, flag2.png, flag_part1). Not `flags.py` or `flagship`.

**The flag prefix.** The owner mentioned "the user's configured flag prefix". There's no saved one today: `--flag-prefix` and the TUI's box are per scan and not stored. So only the known prefixes count. If a saved prefix is added later, add it to `_names()` in the ctf assist module.

## Tests

- `tests/domains/test_ctf_hint.py` (new): the default, names that count and ordinary ones that don't, the folders above, the home folder, once per folder, no tip once CTF is on, the switch (in code and from the CLI), no file opened or stat'ed, the 200-name cap, the tip not taking an idea's place, the CLI printing it unnumbered, and the explicit-choice and old-file cases.
- `tests/test_assist_ui.py`: a TUI test for the tip, last in the list and not repeated.
- Tests that are about CTF ideas now turn them on first, as a person would: an autouse fixture in `tests/core/test_cli_assist.py` and `tests/test_assist_ui.py`. `test_a_part_can_be_turned_off` and `test_a_parts_ideas_can_be_turned_off_from_the_command_line` now start from CTF off.

## Left for the owner

- `athena ctf open FOLDER` opens the TUI with the assistant on, but CTF ideas still follow the setting. It might make sense for that command to turn CTF ideas on for that session only. I didn't, because it would be a second way the setting changes.
- There's no TUI toggle for the switches yet, same as before.

## Proposed README text

Replace the paragraph about turning CTF ideas off with:

> CTF ideas start off, so the assistant doesn't suggest CTF tools for everyday commands like `curl` and `git clone`. Turn them on with `athena assist ideas ctf on`. While they're off, a folder that looks like a challenge (a name like `ctf`, `pwn` or `forensics`, or a file like `flag.txt` or `capture.pcap`) gets one tip saying so, once per folder. Athena only reads the names to decide this, never what's in the files. To stop the tip: `athena assist ideas ctf-hint off`. `athena assist ideas` shows what's on.

Privacy and safety: nothing new is sent. The tip reads names in the command's folder only, and remembers which folders got it only while the assistant runs. Settings gain `assist_ideas_on` and `assist_hints_off`, both lists of part names.
