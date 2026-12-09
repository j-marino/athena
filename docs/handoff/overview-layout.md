# Overview layout

The human output of `athena overview`, the Overview page, and `athena system boot` and `bottlenecks`
was redone to be easier to read. `--json` and `athena.report/1` are unchanged.

## Design

- **Summary first.** `This machine: 5 things to fix, 7 worth knowing, 9 fine, 5 couldn't check.`
  Then a key to the status words, listing only the ones used. A line of the key only breaks between
  entries.
- **Status words, not symbols.** Every item starts with one word in a fixed 9-column slot:
  `URGENT` (high), `FIX` (medium), `NOTE` (low), `UNKNOWN` (couldn't check), `OK` (info in the
  overview), `INFO` (info in the system reports, where it's a measurement). Colour is extra, so
  piped, `NO_COLOR` and colour-blind readers lose nothing.
- **Section headings** are a rule with the name at the left and the section's counts at the right,
  in the same words: `== SSH ===== 1 fix, 1 note, 2 unknown ==`. Box-drawing `─` only on a colour
  terminal, `=` when piped, with `NO_COLOR`, or a non-UTF-8 terminal. Too narrow for both, the
  counts go on the next line.
- **Order within a section:** urgent, fix, note, unknown, ok (stable within a status, so the report's
  rule order stays). Sections keep their fixed order from `rules.SECTIONS`.
- **Wrapping:** title and explanation wrap at the terminal width with a hanging indent at column 11,
  under the title. There's no trailing whitespace, unlike Rich's `Padding`.
- **What to do** is set apart from what it means: `> Title:` then `$ command` on its own line,
  wrapping under the command's first word, then flag notes and `To undo:`.
- **Couldn't check** is plain English from `report_view.CHECK_NAMES` and `REASONS`: "Not checked,
  because it needs root." An id or reason code Athena doesn't know is never printed: it becomes "one
  of the checks in this section" and "it couldn't be read". A check named in `render.MERGED` joins
  its finding instead of getting its own line (only `bluetooth.devices` into `bt.on` so far), and an
  `OK` finding with such a note becomes `UNKNOWN`. A few have a read-only "check it yourself"
  command (`CHECK_COMMANDS`, `CHECK_YOURSELF`).
- **Counts:** "couldn't check" counts checks that didn't run, one each, so a merged one still
  counts. Fine counts only `OK` items.
- **`--brief`** leaves out only `OK` items, and practice and lessons. `UNKNOWN` items always show,
  and the footer says how many fine items were hidden.
- **Default vs `--details`:** as before, fix and urgent items show their explanation. `UNKNOWN`
  items always do. Notes and fine items are one line each unless `--details`. "Learn more" lessons
  are only for items explained in full, as before.
- **TUI:** the same renderables (Rich, via `Static`). The summary at the top, then per section the
  heading and what needs attention, and what's fine folded in a `Collapsible` ("2 fine items"),
  collapsed by default.

## Files

- `packages/linux/src/athena/domains/system/report_view.py`: shared pieces. Status words, check
  names and reasons, `Item`/`Step`, `Hanging` (wrapped text with a hanging indent), `Heading`,
  `Legend`, `render_item`, `render_steps`.
- `packages/linux/src/athena/domains/system/overview/render.py`: `build(report)` groups a report
  into `Overview`/`Section`s, and `renderables`, `summary`, `heading`, `items`, `practice`,
  `footer` lay it out. `text(report, ...)` gives the piped form, for tests. The old `lines()` is
  gone.
- `packages/linux/src/athena/tools/overview/cli.py`: `--brief`, on the main command and each
  section.
- `packages/linux/src/athena/tools/overview/pane.py`, `tools/system/pane.py`: Rich renderables
  instead of joined strings.
- `packages/linux/src/athena/tools/system/render.py`: the system reports use the same items, so
  "Not checked: sys.boot.units (...)" is gone there too.

## Left as it was

- `athena doctor` prints a few fixed lines, not a report, so it doesn't use this renderer.
- `athena packages` and `athena cmd` print findings with their own short code
  (`tools/packages/cli.py`, `tools/cmd/cli.py`). They could move to `report_view` next.
- `overview watch` keeps its one-line timestamped format.
- Seen on this machine, not changed: the title "42 of system services failed" reads oddly (it's
  built in `rules.health`). It's text from the rules, not the layout.

## Tests

In `tests/domains/test_overview.py`, after "How the overview looks to a person": summary counts,
order within a section, wrapping at 80 columns, piped and `NO_COLOR` output is ASCII, colour
terminal gets colour, couldn't-check wording and merging, unknown ids never shown, `--brief`, JSON
unchanged by `--brief`, and the TUI page folding fine items. Two older page tests now read the
rendered screen, since `Static.content` is a Rich `Group` now.
