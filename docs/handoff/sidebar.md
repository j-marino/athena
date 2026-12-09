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

## Rule IDs (started)

`core.findings.Finding` has a `rule` field, empty by default, so the ~140 creation sites that
don't set one keep working. It travels everywhere a finding does:

- The sandboxed worker (`core/isolated.finding_from`) accepts it only if it matches
  `core.findings.RULE_ID` (lowercase words joined by dots, at most 80 characters).
- Progress files save it, and load it only if it's valid. Older files have none.
- `--json` (`core/report.contract_finding`) uses it as `rule`, and leaves out
  `rule_stability: provisional` when there is one. Without one, it's `<tool>.<kind>` and
  provisional, as before.

### Done: the findings the ranking table matched

Every Python-check site whose title matched `next_steps._PRIORITIES` now has a rule, and
`next_steps.RULE_WEIGHTS` ranks by it. Each has the weight its title got before.

| Rule | Weight | Where |
|---|---|---|
| `ctf.file.disguised` | 10 | `tools/ctf/deeper.py` "It's really X, not Y" |
| `ctf.file.bad_header` | 10 | `tools/ctf/deeper.py` "Its first bytes aren't a real ... header" |
| `ctf.archive.zip_password` | 9 | `tools/ctf/analyzers.py` "Password-protected ZIP" |
| `ctf.file.high_entropy` | 9 | `tools/ctf/analyzers.py` "Looks encrypted or compressed" (it got 9 from the word "encrypted") |
| `ctf.git.history` | 9 | `tools/ctf/git_history.py` "Its history has N commits" |
| `ctf.git.removed_secret` | 9 | `tools/ctf/git_history.py` "A commit removed this: ..." |
| `ctf.web.git_exposed` | 9 | `tools/web/inspect.py` "The site exposes its .git folder" |
| `ctf.rsa.decrypted`, `ctf.rsa.broken_key`, `ctf.rsa.small_e` | 9 | `tools/ctf/rsa.py` (results are now 4-tuples ending in the rule) |
| `ctf.brief.hint` | 8 | `tools/ctf/brief.py`, every hint from `brief_hints.json` |
| `ctf.decode.layers`, `ctf.decode.shifted_flag` | 8 | `tools/ctf/deeper.py` |
| `ctf.web.robots`, `.sitemap`, `.hidden_field`, `.html_comment`, `.cookie` | 7 | `tools/web/inspect.py` |
| `ctf.file.embedded`, `ctf.image.trailing_data` | 7 | `tools/ctf/analyzers.py` |
| `ctf.media.embedded`, `.trailing_data`, `.tag_picture`, `.tag_file` | 7 | `tools/steg/media.py` |
| `athena.scan.inside`, `athena.scan.skipped_subfolders` | 6 | `core/findings.py` |

Also given an id but not ranked specially: `ctf.rsa.unbroken` (the tip when RSA holds).

Also switched from title to rule, with the title kept only for findings without one:
`next_steps.route` (the "X is really Y" step of a flag's route) and
`core.findings.is_skipped_subfolders`.

One intended change: a finding with a rule ranks by its rule only, so words a challenge put in a
title (an HTML comment saying "passphrase", a cookie named "encrypted") no longer raise its rank.
On `tests/challenges` the steps are identical with and without rules (checked by ranking each
challenge's findings both ways), and `scripts/trial.py` solves 6 of 6.

Tests: `tests/tools/ctf/test_rule_ids.py`.

### Left

- **The remaining ~115 Python-check sites** have no rule yet. Most rank by kind alone, so they
  matter less. Next most useful: the rest of `tools/ctf/analyzers.py` (ELF protections, PDF, ZIP
  comments, ciphertext clues), `tools/steg/media.py`, `tools/ctf/reversing.py` and `bytecode.py`,
  `tools/ctf/scan.py`'s interesting-file table, and `tools/web/discover.py`. The helpers
  (`FileContext.clue/tip`, `Media.clue/tip/finding`, `web/inspect._finding`) all take `rule=`.
- **Recipe findings** ("Encrypted entry", "passphrase", "compared byte by byte", "XORs bytes",
  "length") still rank by title, since recipes have no way to name a rule. A `# athena: rule ...`
  header in `core/recipes.py` would let them. That's why `_PRIORITIES` stays.
- **Other title matching that's left:** the flag-format tip (`next_steps._FORMAT_TITLE`, which
  also reads the prefix out of the title), `family()` (which groups similar clues by title; keying
  it on rules would merge, say, two different cookies into one step, so it needs a decision), the
  "Next steps" guide and overview guesses (`report.py`, `tui/analysis.py`, `progress.py`,
  `learning.py`), and the learning-link patterns in `domains/ctf/topics.py`.
- A rule catalogue (one place listing every id with a sentence each) would make ids
  discoverable; for now `RULE_WEIGHTS` and the table above are it.
