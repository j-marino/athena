# Copying from recon (and every report page)

Written on 2026-12-09, on the `recon` branch. The owner couldn't copy anything from the Recon page in Konsole. Now every card and finding can be selected with the mouse, and the keyboard can copy a finding or one of its commands. It's done in `src/athena/tui/report_view.py`, so the Overview page gets it too.

## Why selection didn't work

- **Athena never turned selection off.** Textual 8.2.8 has `ALLOW_SELECT = True` on the App, the screen and every widget, and nothing in Athena changes it.
- **Textual can only select text it drew from `Text` or `Content`.** `Widget.get_selection` returns `None` for anything else, and only `Content` draws the highlight and records where each character is. The report's pieces were Rich renderables (`Group`, `Hanging`, `Heading`, `Legend`), so Textual wrapped them in a `RichVisual`. Dragging over them highlighted nothing and copied nothing. The cards were a `Group` of `Text` lines, so they failed the same way.
- **The terminal can't help either.** Textual takes the mouse, so Konsole sees no drag and makes no selection of its own. **Holding Shift while dragging** makes Konsole skip the app's mouse handling and select as usual. That always works, but people rarely know it.
- **Textual's own copy uses OSC 52** (`App.copy_to_clipboard`), an escape sequence asking the terminal to set the clipboard. Whether Konsole honours it depends on its version and settings, so it can't be relied on.

## What changed

- **`RichLines`** is a Textual `Visual`. It draws a Rich renderable with the app's console at the width it's given, then turns the lines into `Content`. So the layout is exactly as before, and Textual can highlight and copy it. It caches one drawing per width.
- **`Selectable`** is a `Static` that wraps any Rich renderable in `RichLines`, and reads the selection back from the drawn text. The summary, headings, the footer parts and recon's cards are all `Selectable`.
- **`ReportItem`** is one finding per widget, instead of one `Static` per section. It can take focus, and keeps its `rv.Item`, so copying has the real title, detail and commands, not the wrapped screen text. `_items` adds the blank lines `rv.spaced` adds when printing.
- **Copying** goes through `copy_text`. It strips escape sequences and control characters (`strip_ansi`, then `sanitize`), and calls `core.clipboard.copy` (wl-copy). Only if that fails does it fall back to OSC 52, with a note saying to hold Shift and drag if pasting gives nothing. Each copy shows a short notification.
- **A focused finding stays focused** when the page re-reads and the list is rebuilt. Focus moves to the finding with the same title, or else one at the same place.
- **Recon's card click** doesn't choose the card if the click ended a drag that selected text.

## How to copy

- **Mouse:** drag over any text. Letting go copies it. `ctrl+c` copies the selection again. A double click selects a whole finding or card.
- **Keyboard:** Tab to a finding. Up and down move between findings. `c` copies the finding as plain text: `STATUS: title`, the detail, then each step as `Title:`, `  $ command` and `  To undo: ...`. `y` copies its first command, bare, ready to paste in a shell. `1` to `9` copy that command.
- All of these keys are `show=False`. Recon's status line says `report_view.COPY_HINT`. **The Overview page has no status line, so its copy keys aren't mentioned anywhere yet.** One line under its panel would do it.

## Tests

`tests/tui/test_report_copy.py`, with `core.clipboard.copy` faked:

- A real mouse drag over a finding's title selects exactly that title, and copies it.
- Every `Selectable` piece can be selected.
- `c` copies the whole finding, with no escape codes. Down then `c` copies the next one.
- `y`, `2` and `9` copy a command or say there isn't one.
- Without wl-copy, the text goes to the terminal through OSC 52.
- On the real Recon page in `AthenaApp` at 100 columns: `c` copies, `ctrl+c` copies a card's selection, and `q Quit` is still in the footer.

## Seen, not done

- Recon's Hardware card re-reads every 2 seconds. If what it shows changes in the middle of a drag, the findings are rebuilt and the selection is lost. When nothing changes, nothing is rebuilt.
- A selection that spans two findings copies the screen text, wrapped lines and indents included. Use `c` for a clean copy of one finding.
- Other pages (CTF, Steg, Web) still use their own copy buttons. They could use `Selectable` for their text too.
