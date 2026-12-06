# Athena

A terminal toolkit for learning CTFs and basic OSINT, with an optional assistant that reacts to what you copy.

> **Early development.** Expect bugs and a small feature set. Results can include false positives or errors, so check anything important yourself. Commands and file formats may still change.

## Who it's for

Athena is for people learning CTFs and security basics who want a nudge on what to try next. It points out clues and suggests commands, but you still do the work. It doesn't replace tools like Ghidra, Wireshark or CyberChef.

It's only tested on Fedora with KDE Plasma on Wayland. Screen capture and the clipboard features need that setup, and other tools may work elsewhere.

## Install

You need [uv](https://docs.astral.sh/uv/), Tesseract for reading text from images, and `wl-clipboard` for the clipboard.

```sh
sudo dnf install uv tesseract wl-clipboard
git clone https://github.com/j-marino/athena.git
cd athena
uv tool install '.[snip]'
```

This puts `athena` in `~/.local/bin`, so you can run it from anywhere. If your shell can't find it, run `uv tool update-shell` and open a new terminal.

To update, run `git pull`, then `uv tool install --force '.[snip]'`. To remove it, run `uv tool uninstall athena`.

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

Add `--help` to any command for its options.

### CTF mode

```sh
athena ctf open ~/ctf/challenge
```

This opens the challenge with the assistant on. In the path box, Tab completes like a terminal. Press `d` to mark a finding done, `n` to add a note, `s` to save your progress to a Markdown report, and `l` to load it again.

**Athena never runs your files or the commands it suggests.** It only reads files, without extracting them or following links. If you run a suggested command, check it first, and only run challenge binaries in a VM or container.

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

Press Enter to use a suggestion and Esc to go back to your tool. Nothing happens until you choose one.

## Privacy

Athena has no accounts or telemetry, and it doesn't use any AI service.

**Clipboard**
- Only watched while the assistant is on, and recognised entirely on your machine.
- Only the latest item is kept, in memory, and it's cleared when you turn the assistant off.
- Anything a password manager marks as secret is skipped. **This relies on the manager setting that marker**, so a password copied any other way is treated as normal text and shown in the panel. Turn the assistant off if that's a concern.

**Network**
- CTF, Steg, Decode, Links & IPs and Screen make no network requests of their own.
- A username lookup sends one request to each of about 700 sites from your IP address, and only after you press Enter.
- Your first lookup also downloads the site lists from GitHub.
- Links and searches open in your normal browser, where you may be logged in. Some sites, like LinkedIn, may show people that you viewed their profile.
- Athena never contacts platforms that ban automated access, like LinkedIn and Instagram. It gives you a link to open yourself.

**Your files**
- People profiles and saved progress are stored in `~/.local/share/athena/`, readable only by you.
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

Each tool is a folder in `src/athena/tools/` that defines a `TOOL`, and Athena finds it automatically. Tools can't import each other, so anything shared goes in `src/athena/core/`. `src/athena/tools/decode/` is a small example to copy.

## Credits

Username lookups use site lists from [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) by Micah Hoffman ([CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)) and [Sherlock](https://github.com/sherlock-project/sherlock) (MIT). Athena downloads them when needed and doesn't bundle them.
