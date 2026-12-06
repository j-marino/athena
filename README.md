# athena

A modular terminal toolkit for reconnaissance, OSINT and CTF work. Each tool lives in its own folder and appears in the TUI and on the command line automatically.

Athena currently targets KDE Plasma on Wayland.

## Tools

| Tool | What it does |
|---|---|
| `screen` | Captures the screen or a region, then reads a QR code and optionally text |
| `osint` | Looks up usernames and real names, and keeps profiles of what you confirm |

## Requirements

- Python 3.12 or newer
- `tesseract` with the `eng` language data, for OCR
- `wl-clipboard`, for copying results
- `xdg-desktop-portal-kde`, for screen capture

```sh
python3 -m venv .venv
.venv/bin/pip install -e .
```

## The TUI

Run `athena` to open the TUI. Select a tool in the sidebar and press Enter to use it. Tab moves between the sidebar and the tool's controls, and `q` quits. The footer lists the keys for the selected tool.

## Screen tool

In the TUI:

| Key | Action |
|---|---|
| `c` | Capture the whole screen |
| `s` | Snip a region |
| `o` | Turn OCR on or off |
| `d` | Set the delay: type the seconds, then press Enter |
| `y` | Copy the QR code |
| `t` | Copy the text |

Captures are instant by default, so a full-screen capture includes the terminal. Set a delay if you need time to switch windows.

On the command line:

```sh
athena screen capture            # capture the whole screen once and print the result
athena screen snip               # select a region of the screen and print the result
athena screen scan IMAGE         # analyze an existing image file
```

These look for a QR code by default. Add `--ocr` to extract text as well.

`capture` and `snip` also take `--delay N`, `--json` and `--save PATH`. `scan` also takes `--json`.

The first capture may show a KDE permission prompt. Approving it should let later captures run without asking.

### Region snip

Region snip needs PySide6, which is an optional extra:

```sh
.venv/bin/pip install -e '.[snip]'
```

The screen freezes when the overlay opens. Drag to select, then drag the handles to adjust. Press Enter or double-click the selection to confirm, or press Esc to cancel. A selection stays on one monitor.

### OCR accuracy

For the best results, snip just the text you want. Athena filters out most misread icons, but a full-screen capture can still pick up stray characters and may mix up neighbouring columns.

## Privacy

Captures stay in memory. The portal writes each screenshot to `~/Pictures`, and Athena deletes that file as soon as it has loaded the image. During a snip, the frozen screen is held in a private temporary folder that's removed afterwards. Nothing is kept unless you pass `--save`.

QR codes can contain anything, so Athena strips control characters from their content and never opens links itself. The only action it offers is copying.

## OSINT tool

The OSINT page has two tabs. Press `1` or `2` to switch.

### Search

Enter a username or a real name, and optionally some clues about the person, then press Enter. Anything with a space counts as a real name.

| Key | Action |
|---|---|
| `u` / `c` | Enter a name or username / clues |
| `Enter` | On a suggested username, check it |
| `o` | Open the selected link |
| `m` | Open the major social sites, each in its own browser tab |
| `s` | Open the web searches built from your clues |
| `a` | Add the selected result to a profile |
| `x` | Stop the lookup |
| `v` | Show results that gave no clear answer |
| `h` | Include or leave out Sherlock's sites |

On the command line:

```sh
athena osint username realgamer --clues "works at microsoft, has a binance account"
athena osint name "Jane Doe" --clues "works at microsoft"
athena osint socials realgamer
athena osint socials "Jane Doe"
```

`username` also takes `--category C`, `--no-sherlock` and `--json`. `name` also takes `--json`.

### Real names

Sites look accounts up by username, so a real name isn't checked against them, and searching for one contacts no sites. You get:

- Web searches for the name, shaped by any clues.
- Each major platform's own people search where it has one, opened in your browser.
- Usernames the person might use, like `janedoe` or `jdoe`. Press Enter on one to check that username.

Other people can share a name, so check before relying on a result.

### Results

Lookups make one plain GET request to each site and read only enough to tell whether the account exists. An account existing doesn't mean it belongs to the person you have in mind.

| Sites | What Athena does |
|---|---|
| Platforms that ban automated access, including LinkedIn, Instagram, Facebook, TikTok and X | Never contacts them. Lists a link for you to open yourself |
| Sites with bot protection | Never contacts them. Lists a link for you to open yourself |
| Adult, dating, health and political sites | Leaves them out entirely |
| Piracy and cracking sites from Sherlock's list | Leaves them out, so your IP address isn't sent there |
| Sites needing POST requests, cookies, tokens or a forged origin | Leaves them out |
| Everything else | Checks automatically |

A site that blocks the request or gives an unexpected response is reported as unclear, never as "doesn't exist".

Results marked `exists` matched text that confirms an account. Results marked `likely` come from Sherlock's looser checks, which only look for signs of a missing account, so open them to be sure. Redirects are refused if they lead to a platform Athena never contacts.

### Smart search with clues

Most services have no public way to ask whether someone has an account, so clues don't check anything directly. Instead, Athena:

- Checks sites that match a clue first, and marks them with ★. A clue can name a site or a category, such as `finance`.
- Builds web searches combining the username with each clue, like `"realgamer" site:binance.com`. You open and read these yourself, as Athena never fetches them.

Clues are matched by simple rules, without AI, and a match doesn't prove who owns an account.

### People

Each person is a Markdown file in `~/.local/share/athena/osint/profiles/`, readable only by you. Edit them with `e`, or in any editor. Fields you add by hand are kept, though comments and formatting in the header aren't preserved when Athena saves the file. A file Athena can't read is reported and left untouched.

| Key | Action |
|---|---|
| `n` / `d` | Create / delete a profile |
| `/` | Search every field |
| `a` / `r` | Add / remove a link |
| `c` | Mark a link confirmed or unverified |
| `o` | Open the selected link |
| `l` | Fill in a lookup with their username or name, ready to start |
| `w` | Open web searches for this person's name, usernames and clues |
| `e` | Edit the file in `$EDITOR` |

Links start as unverified until you confirm them. On the command line, use `athena osint person add | list | search | show | link | edit | delete`.

### Settings

Athena reads optional settings from `~/.config/athena/osint.toml`. Listing `major_sites` replaces the default list.

```toml
search_url = "https://www.google.com/search?q={query}"

[major_sites]
Instagram = "https://www.instagram.com/{account}/"
GitHub = "https://github.com/{account}"
```

### Site list

The site lists come from [WhatsMyName](https://github.com/WebBreacher/WhatsMyName) by Micah Hoffman, licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), and [Sherlock](https://github.com/sherlock-project/sherlock), licensed under the MIT License. Athena downloads them on first use and caches them in `~/.cache/athena/`. Run `athena osint update-sites` to refresh them.

## Adding a tool

Create a folder in `src/athena/tools/`. Athena finds it automatically, with nothing else to register.

```text
src/athena/tools/mytool/
  __init__.py   # defines TOOL
  cli.py        # a Typer app, for `athena mytool ...`
  pane.py       # a ToolPane, for the TUI page
tests/tools/mytool/
```

```python
# src/athena/tools/mytool/__init__.py
from athena.core.tool import Tool


def _cli():
    from athena.tools.mytool.cli import app

    return app


def _pane():
    from athena.tools.mytool.pane import MyToolPane

    return MyToolPane()


TOOL = Tool(
    name="mytool",  # must match the folder name
    title="My tool",
    description="One line for the CLI help.",
    cli=_cli,
    pane=_pane,
)
```

A tool can provide just `cli` or just `pane`. Keep heavy imports inside these two functions, so one tool doesn't slow down the others.

The rules are simple:

- **Tools don't import each other.** Anything they need to share goes in `athena/core/`. A test enforces this.
- **A tool's dependencies** go in `pyproject.toml` as an optional extra if they're large or only some people need them.
- **A tool that fails to load** is reported, and every other tool keeps working.
- **Text from outside Athena is untrusted.** Pass it through `core.sanitize` and display it with markup off.

## Development

```sh
.venv/bin/pip install -e '.[snip]' --group dev
.venv/bin/pytest
.venv/bin/ruff check .
```
