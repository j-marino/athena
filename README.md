# Athena

A terminal toolkit for learning CTFs and basic OSINT, with an optional assistant that reacts to what you copy.

> **Early development.** Expect bugs and a small feature set. Results can include false positives or errors, so check anything important yourself. Commands and file formats may still change.

## Who it's for

Athena is for people learning CTFs and security basics who want a nudge on what to try next. It points out clues and suggests commands, but you still do the work. It doesn't replace tools like Ghidra, Wireshark or CyberChef.

It's only tested on Fedora with KDE Plasma on Wayland. Screen capture and the clipboard features need that setup, and other tools may work elsewhere.

## Install

You need [uv](https://docs.astral.sh/uv/), Tesseract for reading text from images, `wl-clipboard` for the clipboard, and bubblewrap to run recipes in a sandbox. Recipes use tools like `binwalk`, `exiftool`, `steghide` and `pngcheck` when they're installed.

```sh
sudo dnf install uv tesseract wl-clipboard bubblewrap
git clone https://github.com/j-marino/athena.git
cd athena
uv tool install '.[snip]'
```

This puts `athena` in `~/.local/bin`, so you can run it from anywhere. If your shell can't find it, run `uv tool update-shell` and open a new terminal.

Athena needs Python 3.13 or newer, which uv installs for you if your system doesn't have it.

**To update**, run `athena update`. It pulls the latest version into the folder you installed from and reinstalls it, after asking. It won't run if you've changed files in that folder. Updates never touch your own files: recipes are in `~/.config/athena/`, and wordlists, history, progress and profiles are in `~/.local/share/athena/`. If an update changes one of Athena's recipes that you've made your own copy of, yours stays as it is, and `athena recipes list` tells you, so you can compare them with `athena recipes diff`.

To remove Athena, run `uv tool uninstall athena`.

## Quick start

```sh
athena                          # open the TUI: arrow keys and Enter pick a tool, q quits
athena ctf analyze ~/ctf/chal   # scan a challenge folder or file
athena ctf open ~/ctf/chal      # the same, in the TUI with the assistant on
athena explain                  # short lessons on CTF techniques
athena --help                   # every command. Each one has its own --help too
```

Every command and option is listed in the [Command reference](#command-reference) below.

Results start with **Next steps**: the flags Athena found and how it reached each one, then what's most worth looking at next, with a command for each. For example:

```
- TRIAL{n0t_3v3ry_jp9_15_4_p1ctur3}
  holiday_photo.jpg is really a ZIP archive -> notes.txt inside -> found as plain text
```

## Tools

| Tool | What it does | Command line |
|---|---|---|
| **CTF** | Reads challenge files for flags and clues, and says how it found them | `athena ctf analyze PATH` |
| **Steg** | Looks for hidden data in images, audio and video | `athena steg analyze PATH` |
| **Decode** | Decodes base64, hex, base32 and more, through every layer, and identifies hashes | `athena decode auto TEXT` |
| **Web** | Finds clues and unlinked pages on websites you're allowed to test | `athena web inspect URL` |
| **Wordlists** | Downloads and chooses wordlists for passwords, web paths and fuzzing | `athena wordlists get rockyou` |
| **Links & IPs** | Finds links, IPs, domains and CVE numbers in text, and cleans them up | `athena indicators scan TEXT` |
| **OSINT** | Checks where a username exists, and keeps people profiles | `athena osint username NAME` |
| **Screen** | Captures the screen or a region, and reads QR codes and text | `athena screen snip` |

## Keys in the TUI

The footer shows the main keys for each page. These are all of them:

| Where | Keys |
|---|---|
| Everywhere | arrows and Enter to move and choose, Tab between parts of a page, `A` assistant, `T` colour scheme, `q` quit |
| CTF and Steg | `p` path (Tab completes it), Enter scan, `R` subfolders on or off, `F5` scan again, `x` stop |
| A finding | `y` copy the flag or commands, `c` copy its file's path, `d` mark done, `n` add a note, `o` or `?` lesson and links, `v` view its image, `a` open its saved files |
| A challenge | `s` save progress, `l` load it, `w` write a write-up, `r` recipes, `h` what the recipes ran |
| Web | `u` address, `i` inspect, `d` discover, `w` wordlist, `b` open in browser, `s` scope |
| Wordlists | `g` download, `u` use for recipes, `x` remove |

## What the CTF and Steg scans do

- **Read the description** (the README or notes beside the files), use a stated flag format as the prefix, and point out phrases that hint at a technique, like "the cat's name" for a password.
- **Say what a file really is** when its name lies, like a ZIP named `.jpg`, and read inside ZIP, tar and gzip archives.
- **Peel encodings** through every layer and show each step, like `base64 -> base32 -> hex -> ROT13`.
- **Break weak RSA**: a prime shared between keys, a small `e`, close primes, small factors, with the maths shown.
- **Read git history**, including lines a commit removed.
- **Try passphrases from the challenge**: the file name, its metadata and its description, with steghide.
- **Show how a program checks its input**, and try the usual transforms in reverse, like XOR with a key from the code.
- **Read compiled Python** (`.pyc`) without running it.
- **Save files to look at**, like a spectrogram, each colour's lowest-bit plane (Athena points out the one with a pattern), and carved or extracted files. Press `v` or `a` on the finding.

Only the folder you give is scanned, without its subfolders, unless you turn on Recursive (`R`, or `-r`). A folder with only a README and one subfolder is scanned inside it. In the TUI, results are kept: turning Recursive on scans only what's new.

**Learn as you go.** `o` on a finding shows a short lesson on its technique with free links to learn more, and `w` writes up what you did. On the command line: `athena explain rsa` and `athena writeup progress.md`.

**Safety.** Athena never runs challenge files. Its own checks only read them, and archives are read in memory, never extracted to disk. Tools like `binwalk` run only in a sandbox (see [Recipes](#recipes)). If you run a suggested command yourself, check it first, and run challenge binaries only in a VM.

## Recipes

Recipes are small bash scripts that run analysis tools on challenge files. CTF and Steg come with some, like `binwalk`, `exiftool`, `steghide` with no passphrase, and `pngcheck`. Their output is checked for flags, and appears in the findings as "ran". They run alongside Athena's own checks, several at once.

Press `r` on a page to see its recipes. `e` edits one, `n` adds one, `t` turns one on or off, and `x` removes one of yours. Yours are kept in `~/.config/athena/recipes/<section>/`, and editing one of Athena's makes your own copy there, which replaces it.

A recipe looks like this. `{file}` is the challenge file:

```sh
# athena: title = Look for embedded files
# athena: about = binwalk lists files hidden inside this one.
# athena: when = image archive .bin
# athena: needs = binwalk
# athena: timeout = 60
# athena: clue = ^[1-9][0-9]*\s+0x => Something is embedded after the start
binwalk {file}
```

- `{context}` is a file of likely passwords from the challenge: the file's name, phrases in its metadata, and its README. The built-in `steghide-guesses` recipe uses it.
- `category` (like `pwn` or `rev`) says which kind of challenge its clues are about.
- `when` limits it to some kinds of file: `image`, `audio`, `video`, `media`, `archive`, `text`, `binary`, `elf`, `pdf`, `capture`, a format like `png` or `zip`, or an extension like `.bin`. Without it, the recipe runs on every file.
- `needs` skips it when a program isn't installed.
- `clue` turns output lines matching a regex into clues. `show = clues` lists only the flags and clues, and keeps the rest of the output in the history. That suits noisy recipes like `strings`.
- `replaces` names a check of Athena's own that the recipe does instead. The built-in `flags` recipe has `replaces = flags`, so the flag search through files over 1 MB is done by `strings` and `grep`, which are much faster. If that recipe is off or can't run, Athena does the search itself again.

On the command line, `athena ctf analyze` and `athena steg analyze` run the recipes too, unless you add `--no-recipes`. `athena recipes` manages them: `list`, `show`, `run SECTION PATH`, `history SECTION`, `new SECTION NAME`, `enable`, `disable` and `where`.

**Add a section** by making a new folder, like `~/.config/athena/recipes/forensics/`, with recipes in it. It appears in the sidebar the next time you open Athena.

**History.** Press `h` to see every recipe that ran in a section, with its output. Enter runs one again on the same file. It's kept in `~/.local/share/athena/history/`.

**The sandbox.** Recipes only run inside [bubblewrap](https://github.com/containers/bubblewrap), in case a malicious file exploits a bug in a tool. Inside, there's no network and no home folder. The system is read-only, and the challenge file is the only one of yours, also read-only. Work happens in a scratch folder that's thrown away. Each recipe has time, CPU, memory and file size limits, and everything stops when Athena does. Athena also refuses any recipe that would run the challenge file itself, like `bash {file}`. Without bubblewrap, recipes are only shown as commands to try.

## Web

The Web page looks at web challenges. Type the address (`u`), then:

- **Inspect** (`i` or Enter) reads the page and a few files that often hold clues: headers, cookies (decoding JWTs and base64), HTML comments, hidden form fields, forms, the generator tag, links, `robots.txt`, `sitemap.xml`, an exposed `.git` folder, `security.txt`, and the page's own scripts (for API paths, keys and source maps). That's about ten ordinary GET requests. It never sends form data or attacks.
- **Discover** (`d`) looks for pages that aren't linked anywhere, like gobuster or ffuf, using your `web-content` wordlist (`w` picks another). Add extensions such as `php,txt,bak` to try those too. It first learns what this server's "not found" page looks like, so it doesn't report every path on a site that answers 200 to everything.

`b` opens a finding's page in your browser, and `s` shows your scope. On the command line:

```sh
athena web scope add challenge.ctf
athena web inspect http://challenge.ctf:8080/
athena web discover http://challenge.ctf:8080/ --ext php,txt --rate 20
```

**Scope.** Athena only contacts hosts you've added to your scope, and asks before adding one. Only add sites you're allowed to test, like a CTF's challenge servers or your own. Testing other sites can be illegal, even just looking for hidden pages. A redirect to a host outside your scope is shown, not followed. Requests are rate limited (10 a second by default, `--rate` to change), identify themselves as Athena, and bodies are capped at 2 MB. Use `--insecure` (or the Insecure TLS option) for challenges with self-signed certificates.

## Wordlists

Wordlists are kept in one folder per kind, in `~/.local/share/athena/wordlists/`: `passwords`, `usernames`, `web-content`, `subdomains`, `fuzzing` and `api`. Open the **Wordlists** page, or use the command line:

```sh
athena wordlists list              # what's available, and what you have
athena wordlists get rockyou       # download one
athena wordlists get --kind api    # the default list of a kind
athena wordlists default passwords my-list.txt
athena wordlists path passwords    # for your own commands: john --wordlist=$(athena wordlists path passwords)
```

Athena's lists come from [SecLists](https://github.com/danielmiessler/SecLists) (MIT), pinned to a fixed version. Each download is checked against its SHA-256, and a file that doesn't match is not kept. **Put your own lists in the same folders**: Athena uses them, and never changes or removes them.

Recipes can use `{wordlist:passwords}` (or any other kind) for the chosen list, which they see read-only inside the sandbox. A recipe that needs a list you don't have is skipped, with a tip on how to get one.

## Colour schemes

Press `T` to choose a colour scheme. Moving through the list previews each one, Enter keeps it, and Esc goes back. Your choice is remembered. `athena --theme nord` uses one just for that time.

To make your own, add a TOML file to `~/.config/athena/themes/`, like `midnight.toml`:

```toml
primary = "#7aa2f7"
secondary = "#bb9af7"
accent = "#ff9e64"
background = "#1a1b26"
surface = "#24283b"
foreground = "#c0caf5"
success = "#9ece6a"   # flags
warning = "#e0af68"   # clues
error = "#f7768e"
dark = true
```

Only `primary` is needed. The colours of flags, clues and tips come from the theme too.

## The assistant

Press `A` (Shift+a), or start with `athena --assist`, to open a panel beside the current tool. It's off until you turn it on.

When you copy something, each tool checks whether it recognises it, and the panel lists what you could do next. This uses simple pattern matching, not AI, so it can guess wrong. Anything marked "Maybe" is an especially rough guess.

| You copy | It offers |
|---|---|
| A saved person's name or username | Open their profile |
| An @handle or email address | Fill in a username lookup, ready to start |
| A link | Open it, copy a version without tracking tags, or add it to a profile |
| A defanged link | Copy it refanged. Athena won't open it |
| An IP, domain or CVE number | Copy it, or open its WHOIS or NVD page |
| Base64, hex, Morse, binary or a JWT | The decoded text, right in the panel |
| A hash | What type it could be |
| A flag, or a path on this machine | Copy the flag, or analyse the path |
| A web address | Inspect it with the Web tool, asking first if it's not in your scope |

Press Enter to use a suggestion and Esc to go back to your tool. Nothing happens until you choose one.

### Your terminal

The assistant can also follow what you do in your own terminals, outside Athena, and suggest commands and short scripts for it. Install the shell hook once (zsh, bash and fish work):

```sh
athena assist install     # asks first. 'athena assist hook' shows the code it adds
```

Then, while the assistant is on in the TUI, each command you run in any terminal shows up in its panel with ideas. For example:

| You run | It suggests |
|---|---|
| `steghide extract -sf pic.jpg`, and it fails | `stegseek` with your passwords wordlist |
| `file pic.jpg`, or any command on a file | A script of things to try on that kind of file, built from your recipes |
| `unzip secret.zip`, and it fails | `zip2john` and `john` with a wordlist |
| `nc host 1337` | A pwntools script to start from |
| `./chall` | `checksec` first, and running it in a VM |
| `curl http://...` | `athena web inspect`, and `curl -i` for the headers |
| A tool that isn't installed | The command to install it |
| Several commands on the same file | Saving those steps as a recipe, so every scan runs them |

To use it without the TUI, run `athena assist` in a spare terminal or split pane, and it prints ideas as you work in the others. Suggestions are only ever shown, never run.

**What the hook sends, and when.** Only the command you ran, its exit code and its folder, after it finishes. Never what you type before pressing Enter, and never output. It only sends anything while an assistant is running, to a file in your private runtime folder (`$XDG_RUNTIME_DIR`, kept in memory and cleared when you log out), which Athena deletes when the last assistant stops. A command that starts with a space isn't sent, the same as for shell history. Passwords, tokens and keys in commands are hidden before Athena looks at them. `athena assist status` shows whether it's installed and watching, and `athena assist uninstall` removes it.

## Command reference

<!-- cli-reference:start -->
This reference is made from Athena's own --help, so it lists every command and option.
Run `athena COMMAND --help` for the same in your terminal.

| Command | What it does |
|---|---|
| `athena` | A toolkit for learning CTFs and basic OSINT. It reads challenge files for flags and clues, shows how it found them, and suggests what to try next. Challenge files are never run. |
| [`athena update`](#athena-update) | Pull the latest Athena and reinstall it. Your recipes and wordlists are kept. |
| [`athena explain`](#athena-explain) | A short lesson on a CTF technique, like magic bytes, RSA or steghide. Works offline. |
| [`athena writeup`](#athena-writeup) | Turn saved progress into a Markdown write-up: the flag, how, the steps and notes. |
| [`athena assist`](#athena-assist) | Suggest commands for what you run in your other terminals. |
| [`athena assist install`](#athena-assist-install) | Add the hook to your shell's startup file, so the assistant can see your commands. |
| [`athena assist uninstall`](#athena-assist-uninstall) | Remove the hook from your shell's startup file. |
| [`athena assist hook`](#athena-assist-hook) | Print the hook's code, to read it or add it yourself. |
| [`athena assist status`](#athena-assist-status) | Show whether the hook is installed, and whether an assistant is watching. |
| [`athena ctf`](#athena-ctf) | Analyse challenge files for flags, clues and what to try next. |
| [`athena ctf analyze`](#athena-ctf-analyze) | Read challenge files for flags, clues and what to try next. |
| [`athena ctf open`](#athena-ctf-open) | Open the TUI in CTF mode, with the assistant on. Analyses a path, or loads saved progress. |
| [`athena decode`](#athena-decode) | Decode base64, hex, URL encoding and JWTs, and identify hashes. |
| [`athena decode auto`](#athena-decode-auto) | Work out how some text is encoded, and decode it, through as many layers as it has. |
| [`athena indicators`](#athena-indicators) | Find links, IPs, domains and CVE numbers in text, and clean them up. |
| [`athena indicators scan`](#athena-indicators-scan) | Recognise URLs, IPs, domains and CVE IDs. This contacts no sites. |
| [`athena osint`](#athena-osint) | Look up usernames and real names, and keep people profiles. |
| [`athena osint username`](#athena-osint-username) | Find where a username exists, guided by optional clues. |
| [`athena osint name`](#athena-osint-name) | Build searches for a real name. This contacts no sites. |
| [`athena osint socials`](#athena-osint-socials) | Open the major social sites, each in its own browser tab. |
| [`athena osint update-sites`](#athena-osint-update-sites) | Download the latest site list. |
| [`athena osint person`](#athena-osint-person) | Manage saved people profiles. |
| [`athena osint person add`](#athena-osint-person-add) | Create a profile. |
| [`athena osint person list`](#athena-osint-person-list) | List all profiles. |
| [`athena osint person search`](#athena-osint-person-search) | Find profiles containing every word of a search. |
| [`athena osint person show`](#athena-osint-person-show) | Show one profile. |
| [`athena osint person link`](#athena-osint-person-link) | Add a link to a profile. It starts as unverified unless you say otherwise. |
| [`athena osint person edit`](#athena-osint-person-edit) | Open a profile in your editor. |
| [`athena osint person delete`](#athena-osint-person-delete) | Permanently delete a profile. |
| [`athena recipes`](#athena-recipes) | List, add, turn on or off, and run recipes, and see what they ran. |
| [`athena recipes list`](#athena-recipes-list) | List each section's recipes, and whether they're on. |
| [`athena recipes show`](#athena-recipes-show) | Print a recipe. |
| [`athena recipes copy`](#athena-recipes-copy) | Copy one of Athena's recipes to your folder to change it, and print where it is. |
| [`athena recipes diff`](#athena-recipes-diff) | Show how your copy of a recipe differs from Athena's current version. |
| [`athena recipes run`](#athena-recipes-run) | Run only a section's recipes on a file or folder. The files themselves are never run. |
| [`athena recipes history`](#athena-recipes-history) | What a section's recipes ran, newest first. |
| [`athena recipes new`](#athena-recipes-new) | Make a new recipe from a template, and print where it is. A new section is made too. |
| [`athena recipes enable`](#athena-recipes-enable) | Turn a recipe on. |
| [`athena recipes disable`](#athena-recipes-disable) | Turn a recipe off. Athena's own recipes stay where they are. |
| [`athena recipes where`](#athena-recipes-where) | Print the folder your recipes go in. |
| [`athena screen`](#athena-screen) | Capture the screen or a region, then read QR codes and text. |
| [`athena screen capture`](#athena-screen-capture) | Capture the whole screen once and analyze it. |
| [`athena screen snip`](#athena-screen-snip) | Select a region of the screen and analyze it. |
| [`athena screen scan`](#athena-screen-scan) | Analyze an existing image file. |
| [`athena steg`](#athena-steg) | Look for hidden data in images, audio and video. |
| [`athena steg analyze`](#athena-steg-analyze) | Read media for hidden data. |
| [`athena web`](#athena-web) | Look at web challenges for hidden clues and unlinked pages, in scope only. |
| [`athena web inspect`](#athena-web-inspect) | Read a page, its headers and cookies, robots.txt and a few more files, for clues. |
| [`athena web discover`](#athena-web-discover) | Look for pages that aren't linked anywhere, using a wordlist. |
| [`athena web scope`](#athena-web-scope) | The hosts you're allowed to test. |
| [`athena web scope list`](#athena-web-scope-list) | List the hosts in your scope. |
| [`athena web scope add`](#athena-web-scope-add) | Add a host you're allowed to test, like a CTF's challenge server. |
| [`athena web scope remove`](#athena-web-scope-remove) | Remove a host from your scope. |
| [`athena wordlists`](#athena-wordlists) | Download and choose wordlists for passwords, usernames, web paths and fuzzing. |
| [`athena wordlists list`](#athena-wordlists-list) | List the wordlists Athena can download, and the ones you have. |
| [`athena wordlists get`](#athena-wordlists-get) | Download wordlists from Athena's list. Each is checked against its SHA-256. |
| [`athena wordlists remove`](#athena-wordlists-remove) | Remove a wordlist Athena downloaded. Your own files are never removed. |
| [`athena wordlists default`](#athena-wordlists-default) | Choose the list recipes use for a kind. |
| [`athena wordlists path`](#athena-wordlists-path) | Print the path of the list recipes use for a kind, for your own commands. |
| [`athena wordlists where`](#athena-wordlists-where) | Print the folder wordlists are kept in. |

### `athena`

A toolkit for learning CTFs and basic OSINT. It reads challenge files for flags and clues, shows how it found them, and suggests what to try next. Challenge files are never run.

**Start here**

```
athena                       open the TUI: arrow keys and Enter to choose a tool, q quits
athena ctf analyze FOLDER    scan a challenge, then read 'Next steps' at the top
athena ctf open FOLDER       the same, in the TUI with the assistant on
athena explain               short lessons on CTF techniques, like magic bytes or RSA
```

**More**

```
athena steg analyze FILE      hidden data in images, audio and video
athena decode auto TEXT       decode base64, hex and more, through every layer
athena web inspect URL        clues on a website you're allowed to test
athena wordlists get rockyou  download a wordlist
athena assist install         let the assistant suggest commands for your terminal
athena writeup PROGRESS.md    turn saved progress into a write-up
```

```
athena [OPTIONS] [COMMAND] [ARGS]...
```

| Option | Description |
|---|---|
| `--assist` | Start the TUI with the clipboard assistant on. |
| `--theme TEXT` | A colour scheme for this time, like nord. T changes it. |

In the TUI: p sets the path, R scans subfolders, y copies, c copies a file's path, o shows a lesson, w writes a write-up, h shows what recipes ran, T changes colours, A opens the assistant. Every command has its own --help, like: athena ctf analyze --help

### `athena update`

Pull the latest Athena and reinstall it. Your recipes and wordlists are kept.

```
athena update [OPTIONS]
```

| Option | Description |
|---|---|
| `-y`, `--yes` | Don't ask first. |

### `athena explain`

A short lesson on a CTF technique, like magic bytes, RSA or steghide. Works offline.

```
athena explain [TOPIC]
```

| Argument | Description |
|---|---|
| `TOPIC` | A topic, like rsa. Leave out to list. (optional) |

### `athena writeup`

Turn saved progress into a Markdown write-up: the flag, how, the steps and notes.

```
athena writeup [OPTIONS] PROGRESS_FILE
```

| Argument | Description |
|---|---|
| `PROGRESS_FILE` | A progress file you saved. |

| Option | Description |
|---|---|
| `-o`, `--output PATH` | Save it here instead of printing. |

### `athena assist`

Suggest commands for what you run in your other terminals.

```
athena assist [COMMAND] [ARGS]...
```

**Examples**

```
athena assist install   add the hook to your shell, once (it asks first)
athena assist           ideas for what you run in your other terminals
athena assist status    whether the hook is installed and watching
```

Only commands are seen, after you run them, never their output. A command starting with a space is skipped.

#### `athena assist install`

Add the hook to your shell's startup file, so the assistant can see your commands.

```
athena assist install [OPTIONS] [SHELL]
```

| Argument | Description |
|---|---|
| `SHELL` | zsh, bash or fish. Default: your login shell. (optional) |

| Option | Description |
|---|---|
| `-y`, `--yes` | Don't ask first. |

#### `athena assist uninstall`

Remove the hook from your shell's startup file.

```
athena assist uninstall [SHELL]
```

| Argument | Description |
|---|---|
| `SHELL` | zsh, bash or fish. Default: your login shell. (optional) |

#### `athena assist hook`

Print the hook's code, to read it or add it yourself.

```
athena assist hook [SHELL]
```

| Argument | Description |
|---|---|
| `SHELL` | zsh, bash or fish. Default: your login shell. (optional) |

#### `athena assist status`

Show whether the hook is installed, and whether an assistant is watching.

```
athena assist status
```

### `athena ctf`

Analyse challenge files for flags, clues and what to try next.

```
athena ctf COMMAND [ARGS]...
```

**Examples**

```
athena ctf analyze ~/ctf/chal                scan a challenge folder or file
athena ctf analyze . -r --flag-prefix MYCTF  include subfolders, and look for MYCTF{...}
athena ctf analyze chal --save chal.md       also save progress, for 'athena writeup chal.md'
athena ctf open ~/ctf/chal                   the same, in the TUI with the assistant on
```

Results start with 'Next steps': the flags found, how Athena reached them, and what to look at next. Challenge files are never run. Recipes run tools like binwalk in a sandbox.

#### `athena ctf analyze`

Read challenge files for flags, clues and what to try next.

The challenge files are never run. The CTF recipes run tools on them in a sandbox.

```
athena ctf analyze [OPTIONS] PATH
```

| Argument | Description |
|---|---|
| `PATH` | A challenge file or folder. |

| Option | Description |
|---|---|
| `--flag-prefix TEXT` | This competition's flag prefix, like MYCTF. |
| `--json` | Print the result as JSON. |
| `--save PATH` | Also save progress to this Markdown file. |
| `-r`, `--recursive` | Scan inside subfolders too. |
| `--no-recipes` | Only Athena's own checks, without the recipes. |

#### `athena ctf open`

Open the TUI in CTF mode, with the assistant on. Analyses a path, or loads saved progress.

```
athena ctf open [OPTIONS] [PATH]
```

| Argument | Description |
|---|---|
| `PATH` | A challenge file or folder. (optional) |

| Option | Description |
|---|---|
| `--load PATH` | Load saved progress from this Markdown file. |

### `athena decode`

Decode base64, hex, URL encoding and JWTs, and identify hashes.

```
athena decode COMMAND [ARGS]...
```

**Examples**

```
athena decode auto 'ZmxhZ3tleGFtcGxlfQ=='        base64, hex, base32, binary and more
athena decode auto "$(cat message.txt)"          peels every layer and shows each step
athena decode auto TEXT --flag-prefix MYCTF      also undoes ROT13 when it reveals MYCTF{...}
echo TEXT | athena decode auto -                 read from stdin
```

#### `athena decode auto`

Work out how some text is encoded, and decode it, through as many layers as it has.

```
athena decode auto [OPTIONS] TEXT
```

| Argument | Description |
|---|---|
| `TEXT` | The text to decode, or - to read from stdin. |

| Option | Description |
|---|---|
| `--json` | Print the result as JSON. |
| `--flag-prefix TEXT` | This competition's flag prefix, like MYCTF. |

### `athena indicators`

Find links, IPs, domains and CVE numbers in text, and clean them up.

```
athena indicators COMMAND [ARGS]...
```

**Examples**

```
athena indicators scan 'see hxxps://evil[.]com and 10.0.0.5'  find and refang indicators
athena indicators scan "$(cat notes.txt)"                     everything in a file's text
```

#### `athena indicators scan`

Recognise URLs, IPs, domains and CVE IDs. This contacts no sites.

```
athena indicators scan [OPTIONS] TEXT
```

| Argument | Description |
|---|---|
| `TEXT` | The text to scan, or - to read from stdin. |

| Option | Description |
|---|---|
| `--json` | Print the result as JSON. |

### `athena osint`

Look up usernames and real names, and keep people profiles.

```
athena osint COMMAND [ARGS]...
```

**Examples**

```
athena osint username janedoe   where the username exists, across hundreds of sites
athena osint name "Jane Doe"    searches to try for a real name (contacts no sites)
athena osint socials janedoe    open the big social sites in your browser
athena osint person list        your saved people profiles
```

Only look up people you have a good reason to. A matching name isn't proof of who it is.

#### `athena osint username`

Find where a username exists, guided by optional clues.

```
athena osint username [OPTIONS] USERNAME
```

| Argument | Description |
|---|---|
| `USERNAME` | The username to look up. |

| Option | Description |
|---|---|
| `--clues TEXT` | What you know, like "works at microsoft, has a binance account". |
| `--category TEXT` | Only check this site category. |
| `--no-sherlock` | Only use sites with stricter checks. |
| `--json` | Print the result as JSON. |

#### `athena osint name`

Build searches for a real name. This contacts no sites.

```
athena osint name [OPTIONS] NAME
```

| Argument | Description |
|---|---|
| `NAME` | A name, like "Jane Doe". |

| Option | Description |
|---|---|
| `--clues TEXT` | What you know, separated by commas. |
| `--json` | Print the result as JSON. |

#### `athena osint socials`

Open the major social sites, each in its own browser tab.

```
athena osint socials NAME_OR_USERNAME
```

| Argument | Description |
|---|---|
| `NAME_OR_USERNAME` | A username, or a real name. |

#### `athena osint update-sites`

Download the latest site list.

```
athena osint update-sites
```

#### `athena osint person`

Manage saved people profiles.

```
athena osint person COMMAND [ARGS]...
```

#### `athena osint person add`

Create a profile.

```
athena osint person add [OPTIONS] NAME
```

| Argument | Description |
|---|---|
| `NAME` | The person's name. |

| Option | Description |
|---|---|
| `--username LIST[STR]` | A username. |
| `--clues TEXT` | What you know, separated by commas. |
| `--notes TEXT` | Free-form notes. |

#### `athena osint person list`

List all profiles.

```
athena osint person list [OPTIONS]
```

| Option | Description |
|---|---|
| `--json` | Print the result as JSON. |

#### `athena osint person search`

Find profiles containing every word of a search.

```
athena osint person search [OPTIONS] QUERY
```

| Argument | Description |
|---|---|
| `QUERY` | Words to find in any field. |

| Option | Description |
|---|---|
| `--json` | Print the result as JSON. |

#### `athena osint person show`

Show one profile.

```
athena osint person show [OPTIONS] REFERENCE
```

| Argument | Description |
|---|---|
| `REFERENCE` | The profile's reference. |

| Option | Description |
|---|---|
| `--json` | Print the result as JSON. |

#### `athena osint person link`

Add a link to a profile. It starts as unverified unless you say otherwise.

```
athena osint person link [OPTIONS] REFERENCE URL
```

| Argument | Description |
|---|---|
| `REFERENCE` | The profile's reference. |
| `URL` | The link to add. |

| Option | Description |
|---|---|
| `--confirmed` | You've verified it. |

#### `athena osint person edit`

Open a profile in your editor.

```
athena osint person edit REFERENCE
```

| Argument | Description |
|---|---|
| `REFERENCE` | The profile's reference. |

#### `athena osint person delete`

Permanently delete a profile.

```
athena osint person delete [OPTIONS] REFERENCE
```

| Argument | Description |
|---|---|
| `REFERENCE` | The profile's reference. |

| Option | Description |
|---|---|
| `--yes` | Don't ask for confirmation. |

### `athena recipes`

List, add, turn on or off, and run recipes, and see what they ran.

```
athena recipes COMMAND [ARGS]...
```

**Examples**

```
athena recipes list                    every section's recipes, and which are on
athena recipes new forensics my-check  a recipe from a template, in a new section
athena recipes copy ctf binwalk        your own copy of one of Athena's, to change
athena recipes run ctf ~/ctf/chal      run only one section's recipes
athena recipes history ctf --output    what ran, and what it printed
```

#### `athena recipes list`

List each section's recipes, and whether they're on.

```
athena recipes list [SECTION]
```

| Argument | Description |
|---|---|
| `SECTION` | Only this section. (optional) |

#### `athena recipes show`

Print a recipe.

```
athena recipes show SECTION NAME
```

| Argument | Description |
|---|---|
| `SECTION` | A section, like ctf or steg. |
| `NAME` | The recipe's name, without .sh. |

#### `athena recipes copy`

Copy one of Athena's recipes to your folder to change it, and print where it is.

```
athena recipes copy SECTION NAME
```

| Argument | Description |
|---|---|
| `SECTION` | A section, like ctf or steg. |
| `NAME` | The recipe's name, without .sh. |

#### `athena recipes diff`

Show how your copy of a recipe differs from Athena's current version.

```
athena recipes diff SECTION NAME
```

| Argument | Description |
|---|---|
| `SECTION` | A section, like ctf or steg. |
| `NAME` | The recipe's name, without .sh. |

#### `athena recipes run`

Run only a section's recipes on a file or folder. The files themselves are never run.

```
athena recipes run [OPTIONS] SECTION PATH
```

| Argument | Description |
|---|---|
| `SECTION` | A section, like ctf or steg. |
| `PATH` | A file or folder. |

| Option | Description |
|---|---|
| `--flag-prefix TEXT` | This competition's flag prefix. |
| `-r`, `--recursive` | Scan inside subfolders too. |
| `--json` | Print the result as JSON. |

#### `athena recipes history`

What a section's recipes ran, newest first.

```
athena recipes history [OPTIONS] SECTION
```

| Argument | Description |
|---|---|
| `SECTION` | A section, like ctf or steg. |

| Option | Description |
|---|---|
| `-n`, `--limit INT` | How many runs to show. (default: `20`) |
| `--output` | Include what each one printed. |

#### `athena recipes new`

Make a new recipe from a template, and print where it is. A new section is made too.

```
athena recipes new SECTION NAME
```

| Argument | Description |
|---|---|
| `SECTION` | A section, like ctf or steg. |
| `NAME` | The recipe's name, without .sh. |

#### `athena recipes enable`

Turn a recipe on.

```
athena recipes enable SECTION NAME
```

| Argument | Description |
|---|---|
| `SECTION` | A section, like ctf or steg. |
| `NAME` | The recipe's name, without .sh. |

#### `athena recipes disable`

Turn a recipe off. Athena's own recipes stay where they are.

```
athena recipes disable SECTION NAME
```

| Argument | Description |
|---|---|
| `SECTION` | A section, like ctf or steg. |
| `NAME` | The recipe's name, without .sh. |

#### `athena recipes where`

Print the folder your recipes go in.

```
athena recipes where
```

### `athena screen`

Capture the screen or a region, then read QR codes and text.

```
athena screen COMMAND [ARGS]...
```

**Examples**

```
athena screen snip          choose a region, then read any QR code in it
athena screen snip --ocr    and its text too
athena screen capture       the whole screen
athena screen scan qr.png   an image file you already have
```

#### `athena screen capture`

Capture the whole screen once and analyze it.

```
athena screen capture [OPTIONS]
```

| Option | Description |
|---|---|
| `--delay INT RANGE` | Seconds to wait before capturing. (default: `0`) |
| `--json` | Print the result as JSON. |
| `--save PATH` | Also save the image as a PNG here. |
| `--ocr` | Also extract text with OCR. |

#### `athena screen snip`

Select a region of the screen and analyze it.

```
athena screen snip [OPTIONS]
```

| Option | Description |
|---|---|
| `--delay INT RANGE` | Seconds to wait before capturing. (default: `0`) |
| `--json` | Print the result as JSON. |
| `--save PATH` | Also save the image as a PNG here. |
| `--ocr` | Also extract text with OCR. |

#### `athena screen scan`

Analyze an existing image file.

```
athena screen scan [OPTIONS] IMAGE
```

| Argument | Description |
|---|---|
| `IMAGE` | Image file to analyze. |

| Option | Description |
|---|---|
| `--json` | Print the result as JSON. |
| `--ocr` | Also extract text with OCR. |

### `athena steg`

Look for hidden data in images, audio and video.

```
athena steg COMMAND [ARGS]...
```

**Examples**

```
athena steg analyze photo.jpg       metadata, hidden data, steghide with likely passwords
athena steg analyze song.wav        tags, samples' lowest bits, and a spectrogram image
athena steg analyze ~/ctf/stego -r  every media file in a folder and its subfolders
```

Images it makes, like bit planes and spectrograms, are saved under ~/.local/share/athena/artifacts/ and listed with each finding.

#### `athena steg analyze`

Read media for hidden data.

Files are never played or run. The steg recipes run tools on them in a sandbox.

```
athena steg analyze [OPTIONS] PATH
```

| Argument | Description |
|---|---|
| `PATH` | A media file or folder. |

| Option | Description |
|---|---|
| `--flag-prefix TEXT` | This competition's flag prefix. |
| `--json` | Print the result as JSON. |
| `-r`, `--recursive` | Scan inside subfolders too. |
| `--no-recipes` | Only Athena's own checks, without the recipes. |

### `athena web`

Look at web challenges for hidden clues and unlinked pages, in scope only.

```
athena web COMMAND [ARGS]...
```

**Examples**

```
athena web scope add challenge.ctf                     say you're allowed to test a host
athena web inspect http://challenge.ctf:8080/          headers, cookies, comments, robots.txt...
athena web discover http://challenge.ctf:8080/ -x php  look for pages nothing links to
athena web discover URL -w raft-medium-directories     with another wordlist
```

Only test sites you're allowed to, like a CTF's challenge servers.

#### `athena web inspect`

Read a page, its headers and cookies, robots.txt and a few more files, for clues.

```
athena web inspect [OPTIONS] URL
```

| Argument | Description |
|---|---|
| `URL` | A page, like http://host:8080/. |

| Option | Description |
|---|---|
| `--flag-prefix TEXT` | The flag prefix. |
| `--insecure` | Accept any TLS certificate, as CTFs often self-sign. |
| `--json` | Print the result as JSON. |

#### `athena web discover`

Look for pages that aren't linked anywhere, using a wordlist.

```
athena web discover [OPTIONS] URL
```

| Argument | Description |
|---|---|
| `URL` | A page, like http://host:8080/. |

| Option | Description |
|---|---|
| `-w`, `--wordlist TEXT` | A wordlist name or file. Default: web-content. |
| `-x`, `--ext TEXT` | Extensions to try too, like php,txt,bak. |
| `--rate FLOAT` | Requests a second, at most. (default: `10.0`) |
| `--threads INT` | Requests at once. (default: `8`) |
| `--insecure` | Accept any TLS certificate, as CTFs often self-sign. |
| `--json` | Print the result as JSON. |

#### `athena web scope`

The hosts you're allowed to test.

```
athena web scope COMMAND [ARGS]...
```

#### `athena web scope list`

List the hosts in your scope.

```
athena web scope list
```

#### `athena web scope add`

Add a host you're allowed to test, like a CTF's challenge server.

```
athena web scope add HOST
```

| Argument | Description |
|---|---|
| `HOST` | A host or URL. |

#### `athena web scope remove`

Remove a host from your scope.

```
athena web scope remove HOST
```

| Argument | Description |
|---|---|
| `HOST` | A host or URL. |

### `athena wordlists`

Download and choose wordlists for passwords, usernames, web paths and fuzzing.

```
athena wordlists COMMAND [ARGS]...
```

**Examples**

```
athena wordlists list                    what's available, and what you have
athena wordlists get rockyou             download one, checked against its SHA-256
athena wordlists get --kind web-content  the default list of a kind
john --wordlist="$(athena wordlists path passwords)" hash.txt
```

Your own lists go in ~/.local/share/athena/wordlists/<kind>/ and are never changed.

#### `athena wordlists list`

List the wordlists Athena can download, and the ones you have.

```
athena wordlists list [KIND]
```

| Argument | Description |
|---|---|
| `KIND` | Only this kind, like passwords. (optional) |

#### `athena wordlists get`

Download wordlists from Athena's list. Each is checked against its SHA-256.

```
athena wordlists get [OPTIONS] [NAMES...]
```

| Argument | Description |
|---|---|
| `NAMES` | Wordlist names, like rockyou. (optional) |

| Option | Description |
|---|---|
| `--kind TEXT` | Get the default list of this kind. |

#### `athena wordlists remove`

Remove a wordlist Athena downloaded. Your own files are never removed.

```
athena wordlists remove NAME
```

| Argument | Description |
|---|---|
| `NAME` | A wordlist Athena downloaded. |

#### `athena wordlists default`

Choose the list recipes use for a kind.

```
athena wordlists default KIND FILE
```

| Argument | Description |
|---|---|
| `KIND` | A kind, like passwords. |
| `FILE` | A file in that kind's folder, yours or Athena's. |

#### `athena wordlists path`

Print the path of the list recipes use for a kind, for your own commands.

```
athena wordlists path KIND
```

| Argument | Description |
|---|---|
| `KIND` | A kind, like passwords. |

#### `athena wordlists where`

Print the folder wordlists are kept in.

```
athena wordlists where
```
<!-- cli-reference:end -->

## Privacy

Athena has no accounts or telemetry, and it doesn't use any AI service.

**Clipboard**
- Only watched while the assistant is on, and recognised entirely on your machine.
- Only the latest item is kept, in memory, and it's cleared when you turn the assistant off.
- Anything a password manager marks as secret is skipped. **This relies on the manager setting that marker**, so a password copied any other way is treated as normal text and shown in the panel. Turn the assistant off if that's a concern.

**Network**
- CTF, Steg, Decode, Links & IPs and Screen make no network requests of their own, and recipes have no network.
- The Web tool only contacts hosts in your scope, and only when you start an inspection or discovery. Those sites see your IP address.
- Learning resources are only links. They open in your browser when you choose one.
- Wordlists are only downloaded when you ask, from GitHub.
- A username lookup sends one request to each of about 700 sites from your IP address, and only after you press Enter.
- Your first lookup also downloads the site lists from GitHub.
- Links and searches open in your normal browser, where you may be logged in. Some sites, like LinkedIn, may show people that you viewed their profile.
- Athena never contacts platforms that ban automated access, like LinkedIn and Instagram. It gives you a link to open yourself.

**Terminal**
- The shell hook sends nothing unless an assistant is running, and only on this machine. See [Your terminal](#your-terminal).

**Your files**
- People profiles, saved progress and recipe history are stored in `~/.local/share/athena/`, readable only by you. Recipe history includes each recipe's output and the paths of the files it ran on.
- Screenshots are held in memory. KDE briefly saves each one to `~/Pictures`, and Athena deletes it straight away, though a crash could leave one behind.

## Use it responsibly

Only use Athena on CTF challenges and accounts you're allowed to investigate. A matching username doesn't prove who owns an account. Profiles contain personal data, and data protection laws may apply to how you keep them. Username lookups deliberately skip adult, dating, health and political sites.

## Development

```sh
uv sync --extra snip
uv run athena
uv run pytest
uv run ruff check .
```

`uv run python scripts/trial.py` runs Athena on the challenges in `tests/challenges/` and reports how many it solves while showing the way. A test fails if that drops.

Each tool is a folder in `src/athena/tools/` that defines a `TOOL`, and Athena finds it automatically. Tools can't import each other, so anything shared goes in `src/athena/core/`. `src/athena/tools/decode/` is a small example to copy. Athena's built-in recipes are in `src/athena/recipes/<section>/`.

## Credits

Username lookups use site lists from [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) by Micah Hoffman ([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)) and [Sherlock](https://github.com/sherlock-project/sherlock) (MIT). Athena downloads them when needed and doesn't bundle them.
