# One layout for big reports

Written on 2026-12-09, on the `recon` branch. Recon's output was hard to read, like the overview's before `overview-layout.md`. Instead of giving recon its own copy, the layout moved into core: `src/athena/core/report_view.py`, with the TUI half in `src/athena/tui/report_view.py`. Recon, the overview, `athena system` and `athena packages` all print through it. `--json` and `athena.report/1` are unchanged, byte for byte.

## How a tool uses it

`core/report_view.py` imports only `contract`, `core.flag_notes` and `core.sanitize`. Its docstring has this example:

```python
from athena.core import report_view as rv

WORDS = rv.Words(subject="Recon", names={"recon.radio.wifi": "the Wi-Fi networks nearby"})
view = rv.build({"radio": "Radio"}, [("radio", finding)], [("radio", check)], WORDS)
for part in rv.renderables(view, details=False, brief=False):
    console.print(part)
```

- **`Words`** is how one tool talks:
  - `subject` starts the summary line.
  - `names` and `reasons` turn check ids and reason codes into words.
  - `plain_reasons` shows a reason that's already a sentence as it is.
  - `check_yourself` and `check_commands` add a read-only step to check it yourself.
  - `fine` sets whether info shows as `OK` or `INFO`, with `info_meaning` and `info_count`.
  - `shell_quote` and `undo_label` change how commands and their undo are printed.
- **`build(sections, findings, checks, words, merged=None) -> View`.** `sections` maps a name to its title, in order. Findings and checks are `(section, item)` pairs, and only checks that didn't run are shown.
- **`renderables(view, details, brief, unicode, tip)`** gives the whole report. Its pieces are public for a tool that adds its own part: `summary`, `body`, `footer`, `hidden`, `heading`, `items`, `render_item`, `render_steps`, `Hanging`, `Heading` and `Legend`. **`to_text`** gives the piped form, for tests.
- **TUI:** `ReportView(summary_id=...)`, with `await show(view, after=[...])` and `await message(text)`.
  - Fine items are folded.
  - Showing the same view again changes nothing.
  - A fold a person opened stays open when the page re-reads, as recon's Hardware card does every 2 seconds.

## The layout

As in `overview-layout.md`, with these additions:

- **Details keep their lines.** `Saw:`, `Means:`, `Do:`, `Careful:` and `What it can't do:` are bold. Indented lines are kept, and `- ` list items wrap under their own text.
- **Actions come after the text:** `> Title:`, then `$ command`, then `To undo: ...` (or the tool's `undo_label`).
- **A one-line detail** renders exactly as before.
- **Saw / Means / Do is read from the lines,** not stored as a structured field. A field would have meant rewriting every recon finding and changing the JSON.

## Per tool

- **Overview and `athena system`:** byte-identical output, checked at 60, 80 and 100 columns with `--details` and `--brief`. The only exception is "1 fine item isn't shown", which used to read "1 fine items aren't shown". The linux part keeps its check names and reasons in `domains/system/wording.py`.
- **Recon:**
  - `INFO` means "nothing wrong, for your information", because these are things recon saw, not proof that all is well.
  - New options: `--details` and `--brief` on `athena recon`, and `--brief` on `usb`, `connections` and `public`. **Radio has no `--brief` yet**: it's one parameter to add in `cli_radio.py`.
  - Checks that didn't run are named by `render.CHECK_NAMES`, never by id.
  - `usb image` is one section, "What's on it". `usb found` is a step guide and keeps its own layout.
  - The page uses `ReportView`, and choosing a card still filters it.
- **Packages:** converted, with two sections, Updates and Installed packages. It no longer prints ids, and its JSON is unchanged.

## Next to move, with rough sizes

- `athena cmd explain` and `check` (`tools/cmd/cli.py`, about 20 lines of printing): easy, like packages was.
- `athena systems` (`tools/systems/report.py`, 145 lines): already builds contract reports for `--json`.
- `ctf analyze`, `steg`, `web` and `recipes run` (`core/report.py`, 390 lines): the biggest. They use `core.findings.Finding` kinds, not severities, and lead with flags. They need a mapping from kind to status, and must keep `ranking`'s flag-first order. That's a design job of its own.
- `games list` (about 40 lines): a list of levels, not findings. It could borrow `Heading` and `Hanging` only.
- `athena background` (192 lines): its last-run findings could use `render_item`.
- `doctor` (7 lines of fixed output): leave it.

## Seen, not fixed

- Some recon reasons contain probe codes, like "gave nothing (missing_program)" in `connections.py` and `radio.py`. The layout prints reasons as written, so the fix belongs in those files.
- The USBGuard rule lines in `hardware.py` would read better indented by two spaces, so they show as code.
- `tests/recon/test_connections.py::test_the_page_shows_the_connections_card` now waits for both lines of the Connections card, because the findings list fills after the cards. Why the second line was sometimes missing wasn't pinned down. It may hide a real timing change on the page.

## Tests

- `tests/core/test_report_view.py`: order, counts, wrapping at 80 columns, ASCII when piped or with `NO_COLOR`, `--brief`, no ids shown, sanitized reasons, merging, `INFO`, shell quoting, no markup, and a TUI fold staying open after a refresh.
- `tests/recon/test_layout.py`: `--json --stable` is byte-identical to `fixtures/layout-report*.json`, which is built from the synthetic BadUSB tree. `--brief` and `--details` don't change the JSON.
