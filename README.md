# athena

A terminal app that captures your screen, decodes a QR code and extracts text with OCR.

Athena currently targets KDE Plasma on Wayland and reads one QR code per image.

## Requirements

- Python 3.12 or newer
- `tesseract` with the `eng` language data, for OCR
- `wl-clipboard`, for copying results
- `xdg-desktop-portal-kde`, for screen capture

```sh
python3 -m venv .venv
.venv/bin/pip install -e .
```

## Usage

```sh
athena                    # open the TUI
athena capture            # capture the screen once and print the result
athena scan IMAGE         # analyze an existing image file
```

`athena capture` also takes `--delay N`, `--json`, `--save PATH` and `--no-ocr`. `athena scan` also takes `--json`.

In the TUI, press `c` to capture, `y` to copy the QR code, `t` to copy the text and `q` to quit. A capture starts after a 3-second countdown, so you can switch away from the terminal. Use `athena --delay N` to change it.

The first capture may show a KDE permission prompt. Approving it should let later captures run without asking.

## Privacy

Captures stay in memory. The portal writes each screenshot to `~/Pictures`, and Athena deletes that file as soon as it has loaded the image. Nothing is kept on disk unless you pass `--save`.

QR codes can contain anything, so Athena strips control characters from their content and never opens links itself. The only action it offers is copying.

## Development

```sh
.venv/bin/pip install -e . --group dev
.venv/bin/pytest
.venv/bin/ruff check .
```
