# Phase 8: general command help. Notes for whoever picks this up

Done on the branch `worktree-agent-a91700b9e36bfdc9f`, which is merged up to date with `linux-poweruser` (at `bd98689`).

## What's done

**General ideas, from the Linux part** (`packages/linux/src/athena/domains/shell/assist.py`, registered as the `assist` provider in `parts/linux/__init__.py`). Each idea comes from the exit code, the folder, or facts read from files without running anything: whether a file exists, its permission bits, its first line, and the small files in `.git`. When an idea is only possibly the cause, the text says so and it's `low` confidence, so it's shown last. Every one is copy-only: none has `runs`.

| Trigger | Ideas |
|---|---|
| Exit 127, plain name | Swapped letters (`gti` gives `git`; only swaps count, since `htop` isn't a slip for `top`), then the package search for this distro |
| Running a path (`./x`, 126 or 127) | No x bit: `ls -l` and `chmod u+x`, with a warning to trust the file first. Windows line endings on the `#!` line: `sed -i 's/\r$//'`. A `#!` interpreter that isn't there. A folder |
| Any failure naming a path you can't read or enter | `ls -ld` and `namei -l`, and "use sudo" only for system folders |
| `... > file` failing on a file you can't write | `cmd \| sudo tee file` (or `tee -a` for `>>`), explaining why `sudo echo > f` can't work |
| `systemctl start/stop/restart/reload/enable/disable` | Exit 5: no such unit, `list-unit-files '*name*'`. Exit 4 without sudo: run with sudo. Otherwise `status` and `journalctl -xeu`, keeping `--user`. Codes measured on Fedora 45 |
| `ssh`, exit 255 only (other codes are the remote command's) | A private key readable by others (mode only): `chmod 600`. `ssh -v`. Host key changed: `ssh-keygen -R`, low, with the risk explained |
| `tar` | No `-f`. Creating with nothing to add. The archive is empty, a ZIP, or an HTML page. Otherwise `file` and `tar -tvf`, low |
| `git` | Not in a repository. A merge or rebase in progress. `commit` with no `user.email` anywhere (an `[include]` counts as set). `push` with no upstream (from `.git/config`): `git push -u origin HEAD`. Low ideas for push, pull, checkout and commit. `clone` into a non-empty folder, ssh addresses (`ssh -T`), and `git ls-remote` |

**A switch per part.** `athena assist ideas` lists the parts with ideas and whether each is on. `athena assist ideas ctf off` turns CTF ideas off, in the CLI assistant and the TUI, from the next command. It's the `assist_ideas_off` setting (a list of part names), read in `core/cli_assist.suggest`. `core/parts.providers_by_part` is new. Default: everything on, so the existing assist tests pass unchanged with CTF ideas on. The 3-idea cap is untouched.

**Per-distro install hints.** `core/distro.py` reads `/etc/os-release` only, no processes. The package manager follows `ID` and `ID_LIKE` (Rocky gets dnf). Package names are only trusted for the distributions they were checked on: Fedora, Debian and Ubuntu (and derivatives with `ID_LIKE` debian or ubuntu), Arch (and `ID_LIKE` arch), openSUSE Tumbleweed and Slowroll. Anything else gets the package search instead of a named package.

The CTF table (`packages/ctf/src/athena/domains/ctf/assist.py`, `PACKAGES` and `ELSEWHERE`) was checked like this, for each of the 20 programs:
- Fedora 45: the file lists from mdapi.fedoraproject.org.
- Debian 13 and Ubuntu 24.04: the filelist pages on packages.debian.org and packages.ubuntu.com. An apt name is only listed if it's right on both.
- Arch: archlinux.org's package file lists (official repos only, no AUR).
- Tumbleweed: the oss and non-oss repo metadata (`primary.xml`), which lists every file in a `bin` folder.

What that turned up:
- Two Fedora hints were wrong: there's no `sqlmap` package (now `pipx install sqlmap`), and `xxd` is its own package, not `vim-common`.
- Fedora's and Debian's `john` have no `zip2john`. Those now point to John the Ripper's jumbo version.
- Left out where they aren't packaged: steghide and pngcheck on Arch; steghide, foremost, gobuster and sqlmap on Tumbleweed; radare2 on Debian 13.
- On Arch, exiftool lives in `/usr/bin/vendor_perl`, which is on Arch's default PATH. On Debian, `john` is in `/usr/sbin`. On Tumbleweed, nmap is in the non-oss repo.

The generic "find which package" search moved to the Linux part. The CTF part still gives it when Linux ideas are off or the Linux part isn't installed (`cli_assist.active_parts`). The searches are `dnf provides '*/bin/X'`, `apt-file search --regexp '/bin/X$'` (it says to install apt-file first), `pacman -F X` (it says to run `pacman -Fy` once), and `zypper search --file-list /usr/bin/X` (from zypper's own manual).

**The man page table** in `tests/domains/test_commands.py` grew from 10 to 178 hand-checked pairs across 46 pages, with **zero wrong** on Fedora 45. Getting there needed three parser fixes in `commands.parse_manual`:
- A meaning given to flags on two different lines is dropped, because it doesn't tell them apart. grep's `-c` and `-l` both came out as "suppress normal output".
- A full stop straight after a space no longer ends the sentence, and a meaning that ends on a word like "with" or "of" is dropped. ls `-a` came out as "do not ignore entries starting with".
- curl's leading `(HTTP FTP)` is removed.

118 of the 178 pairs get a meaning. The other 60 get none, which is allowed.

**Smaller items:**
- `e1` in `athena assist` lists every flag in idea 1. It gives each meaning and where it came from (Athena's notes or the manual page), or says "Athena doesn't know this one. Try: man X". It uses the `command_help` provider (`explain_all`) and falls back to curated notes without the Linux part. A dim line at start-up mentions it.
- `athena recipes show` ends with "What the flags mean:", from curated notes only. `--json` has `explain`.
- Man page cache: `~/.cache/athena/flag-notes/<page>.json`, keyed by the program file's mtime and size plus `PARSER_VERSION`. A damaged file is re-read from the manual.

## What's left

- **Man meanings in the one-line notes.** The table now passes with zero wrong, so the gate in plan 4.11 is met. But I didn't switch it on. It needs man lookups in the assistant's worker thread, using the new cache, with "not ready yet, show next time" behaviour, so a slow `man` never delays an idea. Those meanings should also be marked, or kept out of the passive tip line. Until then, man meanings appear only in `e1` and `athena cmd explain`.
- **TUI:** there's no on/off toggle for each part's ideas in the TUI yet (the setting works there, but only the CLI changes it), and no `?` for all flags.
- **Smarter CTF defaults:** CTF ideas could stay on but only fire for `curl` and `git clone` inside something that looks like a challenge folder. That's a judgement call for the owner. For now it's the switch.
- **Install hints for general tools** (jq, htop, ripgrep and so on) would need the same checking. Today any program gets the package search.
- Package names should be re-checked when Debian 14, Ubuntu 26.04 or Fedora 46 ship. The test only checks the Fedora/apt/pacman/zypper mapping, not the real archives.
- The man table was checked on Fedora only. Debian's and Arch's pages can differ.

## Proposed README text

Under the assistant section:

> The assistant also helps with ordinary commands, not just CTFs. When a command isn't found, it tells you how to find the package on Fedora, Debian, Ubuntu, Arch or openSUSE. It also explains exit codes 126 and 127, files you don't have permission to read, `sudo echo ... > file`, services that won't start, and common `ssh`, `tar` and `git` failures. It only sees the command and its exit code, never the output. So when something is only a possible cause, it says so.
>
> To stop CTF ideas for everyday commands like `curl` and `git clone`: `athena assist ideas ctf off`. `athena assist ideas` shows which parts are on. In `athena assist`, type `e1` to see what every flag in idea 1 means, and where each meaning came from.

Privacy and safety: nothing new is sent or stored, apart from the man page cache in `~/.cache/athena/flag-notes/`. It holds the parsed meanings of manual pages, never commands. Every new idea is copy-only.
