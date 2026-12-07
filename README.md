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

## Usage

Run `athena` to open the TUI. In the sidebar, use the arrow keys to look around and Enter to open a tool. The footer lists the keys for the current page, and `q` quits.

| Tool | What it does | Command line |
|---|---|---|
| **CTF** | Reads challenge files for flags and clues, and suggests what to try next | `athena ctf analyze PATH` |
| **Steg** | Looks for hidden data in images, audio and video | `athena steg analyze PATH` |
| **Decode** | Decodes base64, hex, URL encoding and JWTs, and identifies hashes | `athena decode auto TEXT` |
| **Links & IPs** | Finds links, IPs, domains and CVE numbers in text, and cleans them up | `athena indicators scan TEXT` |
| **OSINT** | Checks where a username exists, builds searches for real names, and keeps people profiles | `athena osint username NAME` |
| **Screen** | Captures the screen or a region, and reads QR codes and text | `athena screen snip` |
| **Web** | Finds the clues in web challenges, and pages that aren't linked anywhere, on sites you're allowed to test | `athena web inspect URL` |
| **Wordlists** | Downloads and chooses wordlists for passwords, usernames, web paths and fuzzing | `athena wordlists list` |

Add `--help` to any command for its options.

### CTF mode

```sh
athena ctf open ~/ctf/challenge
```

This opens the challenge with the assistant on. In the path box, Tab completes like a terminal. Press `d` to mark a finding done, `n` to add a note, `s` to save your progress to a Markdown report, `l` to load it again, `r` to see the recipes and `h` for the history. `y` copies a flag or a finding's commands, and `c` copies the full path of its file.

A folder is scanned without its subfolders unless you turn on **Recursive**, with `R` in the TUI or `--recursive` (`-r`) on the command line. Athena tells you when it skipped some. In the TUI, results are kept: turning Recursive on scans only the subfolders that haven't been scanned yet, and turning it off hides them without forgetting them. Press `F5` (or `Ctrl+R`) to scan everything again from scratch.

**Learning resources.** The Details panel lists free pages that teach what a finding is about, like stack canaries for a binary without one, or the PNG specification for a broken chunk. Press `o` to pick one and open it in your browser. With nothing selected, `o` offers beginner guides. The links are in `src/athena/data/learning.json`, and Athena never fetches them itself.

**Athena never runs challenge files.** Its own checks only read them, without following links. Files inside ZIP, tar and gzip archives are read in memory, never extracted to disk, with limits so an archive bomb can't fill memory.

Beyond flags and file types, the CTF checks:

- **Call out files whose name lies**, like a ZIP archive named `.jpg`, and explain magic bytes.
- **Peel layered encodings** (base64, base32, hex, binary, decimal, URL, ascii85, then ROT13, Caesar or reversed) and show every step, like `base64 -> base64 -> base32 -> hex -> ROT13`.
- **Try the quick RSA breaks**: a prime shared between keys (gcd), a small `e`, close primes (Fermat), small factors. When one works, the maths is shown step by step with a script to do it yourself.
- **Read a challenge's git history** in the sandbox, with git's hooks and config-driven programs switched off: the commits, lines a commit removed, and flags decoded from them.
- **Try passphrases from the challenge itself**: its file name, its metadata and its README, in a few capitalisations, with steghide.
- **Show how a program checks its input**: the length check, the comparison with a table in memory, XOR keys, and the read-only data. Recipes run tools like `binwalk` and `exiftool` on them, but only in a sandbox (see [Recipes](#recipes)). If you run a suggested command yourself, check it first, and only run challenge binaries in a VM or container.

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

Each tool is a folder in `src/athena/tools/` that defines a `TOOL`, and Athena finds it automatically. Tools can't import each other, so anything shared goes in `src/athena/core/`. `src/athena/tools/decode/` is a small example to copy. Athena's built-in recipes are in `src/athena/recipes/<section>/`.

## Credits

Username lookups use site lists from [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) by Micah Hoffman ([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)) and [Sherlock](https://github.com/sherlock-project/sherlock) (MIT). Athena downloads them when needed and doesn't bundle them.
