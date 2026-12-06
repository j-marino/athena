# athena

A modular terminal toolkit for reconnaissance, OSINT and CTF work. Each tool lives in its own folder and appears in the TUI and on the command line automatically.

Athena currently targets KDE Plasma on Wayland.

## Tools

| Tool | What it does |
|---|---|
| `screen` | Captures the screen or a region, then reads a QR code and optionally text |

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
