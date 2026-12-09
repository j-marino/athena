# Phase 5b: grouped sidebar and rule IDs

## Grouped sidebar (done)

- `src/athena/tui/sidebar.py`: `arrange()` sorts pages into groups from what parts declare
  (`Part.tools`, and the folders in a part's `recipes/`), read through `core.parts.installed()`.
  Nothing imports a part. Groups follow the order of `data/parts.json`, then any other part by
  name. Inside a group, pages keep the order the part lists its tools in.
- Pages no part owns (Welcome, Ask) come first with no heading. A part with only one page
  (Screen, Games, Systems) also gets no heading, since a heading over one row is noise. Recipe
  folders a person made go under "Your recipes". With no parts installed every page is shown on
  its own, as before.
- `Sidebar` is still an `OptionList` with id `tools`, so the lazy page building and the
  arrow-key switching are unchanged. Enter (or a click) on a heading folds or opens it; left folds
  the current group and moves to its heading, right opens a folded heading. A heading never
  changes the page shown. A folded heading shows how many pages are in it, like `▸ CTF (5)`.
- Folded groups are remembered in `settings.json` as `sidebar_folded`. A suggestion sent to a
  page in a folded group opens that group. Athena opens on the first page showing.
- The keys are `show=False`, so the footer still shows `q Quit` at 100 and 80 columns. The
  welcome page's help mentions them.
- Tests: `tests/tui/test_sidebar.py`. `tests/test_shell.py` now walks `Sidebar.page_names()`
  instead of raw options, since headings are options too. `tests/games/test_pane.py`'s real
  terminal test presses down up to 24 times instead of 12, since headings are rows.
- Checked by screenshots at 100 and 80 columns, folded and open.

Proposed README text, for whoever owns the README (where the TUI keys are described):

> The sidebar groups pages by part, like CTF, OSINT and Linux. Press Enter on a group's name, or
> the left and right arrows, to fold it away or open it again. Athena remembers which groups you
> folded.

## Rule IDs

See the section below for what was done.
