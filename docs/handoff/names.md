# Clearer page names

The sidebar showed tool titles like "CTF" under a "CTF" heading and "OSINT" under "OSINT", which
said nothing about the page. Every `Tool.title` is now a short, plain name for what the page does.
Only display titles changed: tool `name`s, CLI commands (`athena ctf`, `athena osint`,
`athena screen` and the rest), part names and group headings are as they were.

## Names

The sidebar's inside is 20 columns at any terminal width (`SIDEBAR_WIDTH = 24`, less the border
and padding), and a page in a group is indented by two. So a grouped page's title can be 18
characters, and a page on its own 20. `tests/tui/test_sidebar.py` checks every real row fits on
one line at 80x24, that no two pages share a title, and that no page is named like a group.

| Tool (`name`) | Old title | New title | Why |
|---|---|---|---|
| `ctf` | CTF | Analyze challenge | It reads challenge files and says what to try. "CTF" under "CTF" said nothing. Spelt like the `analyze` command. |
| `steg` | Steg | Hidden data (steg) | Says what it finds; keeps the word learners search for. Exactly 18 with the indent. |
| `decode` | Decode | Decode text | Says what you give it: pasted text, not files. |
| `web` | Web | Web challenges | It inspects sites you may test, not the web in general. |
| `wordlists` | Wordlists | Wordlists | Already plain, and the word every guide uses. |
| `osint` | OSINT | Username search | The page searches for a username (or a real name) and keeps profiles of who you found. Its first tab is the search. "People search" was the other choice, since it also takes real names; "Username search" is what the owner asked for and what tools like Sherlock are called. |
| `indicators` | Links & IPs | Links, IPs & CVEs | It also finds CVE numbers, which the old name hid. |
| `screen` | Screen | Screen text & QR | Says it reads text (OCR) and QR codes from the screen. "Text & QR from screen" was 21 characters, one too wide to fit. |
| `system` | System | Boot time | The page only shows what took the time on the last boot. Bottlenecks are CLI only, so "Boot & speed" would promise more than the page has. |
| `overview` | Overview | Machine overview | An overview of what was unclear on its own. |
| `games` | Games | Practice games | Says they're for learning. Each level is a real problem to fix in a sandbox. |
| `systems` | Systems | Rust practice | The only language so far is Rust, and "Systems" next to "System" was confusing. If another language is added, "Systems coding" (14) fits. |
| `ask` | Ask | Ask a question | A verb alone read like a button. |
| `packages` | Packages | Package health | No page, so not in the sidebar. Says it checks, not installs. |
| `tips` | Tips | Shell tips | No page. Says what the tips are about. |
| `cmd` | Commands | Explain a command | No page. Says what it does, and that it doesn't run anything. |
| `background` | Background | Hourly checks | No page. It's a one-shot timer about once an hour, and "Background" sounded like something always running. "Login checks" was suggested, but it doesn't run at login. |
| `recipes` | Recipes | Recipes | No page (recipes live on each section's page). Already the word Athena uses everywhere. |

Group headings stay CTF, OSINT and Linux: short, familiar, and the names people install parts by.
Part titles in `data/parts.json` and each `PART` are unchanged too, so `athena parts --json` is the
same. A part with one page (Screen, Games, Systems) has no heading, so only its page title shows.

Two finding texts that named a page were updated: `tools/ctf/analyzers.py` now says "Athena's
Hidden data (steg) page". The "Wordlists page" mentions in `tools/web` still match. Docstrings of
the System and Ask panes say what they're called in the sidebar. `core/tool.py` says a title is
for display only.

## Saved state

Nothing keys on a title, so nothing needed migrating. Checked:

- `sidebar_folded` in `settings.json` holds part names (`ctf`, `osint`, `linux`).
- Sidebar rows and page ids use the tool `name` (`tool-<name>`), and so do suggestions
  (`Suggestion.tool`), `AthenaApp(start=...)`, progress files (`load(file, "ctf")`), lessons,
  learning links and the parts catalogue.
- Recipe section pages are titled from the folder name, and use it as their id. The built-in
  `ctf` and `steg` folders are tools, so their recipe pages take the tool's title.
- The welcome page lists title and description, and lines them up by the longest title, so it
  adjusts by itself.

## Splits considered

None were made. A split means a second tool folder, and tools never import each other, so the
shared code would first have to move into a domain. Where a page's two halves share their state,
that's a rewrite, not a rename.

- **Screen: OCR versus QR.** Not split. They aren't separate modes: one capture or snip feeds one
  `pipeline.analyze`, which always reads QR codes and also reads text when OCR is on. Two pages
  would mean capturing twice to get both, and the OCR toggle already lets a person skip the slow
  part. The new name says it does both.
- **OSINT: Search versus People.** Not split. The tabs share one `ProfileStore`, and they hand off
  to each other: "look up this person" jumps from People to Search with their clues filled in, and
  a search result can be saved to a profile. Suggestions route to either tab through one
  `receive`. Splitting would break those hand-offs or need a cross-tool message.
- **Decode: decoding versus hash identification.** Not split. It's one text box, and Athena works
  out whether the text is an encoding or a hash, which is the point for a beginner who doesn't
  know which they have.
- **Web: inspect versus discover.** Not split. Both work on the same scope and target, and
  discover follows on from inspect.
- **Linux: boot time versus bottlenecks.** Nothing to split: the page only shows boot time, and
  bottlenecks is CLI only. Adding a bottlenecks page would be new work, not a split.
- **Games and Rust practice.** Already separate tools.

## CLI aliases

None added. Clearer aliases (`athena username`, `athena boot`) would put two names on every help
screen and in the manual for one command, and `tests/test_cli_compat.py` would then pin both
forever. The `--help` descriptions already say what each command does, so they were left alone.

## Screenshots

`run_test` with the real tools, at 80 and 100 columns, with the groups open and folded:
`names-80.svg`, `names-80-folded.svg`, `names-100.svg`, `names-100-folded.svg` in the session
scratchpad. `q Quit` shows in the footer in each, and no title wraps, at 24 rows too.

## Proposed README text

For whoever owns the README, where the TUI's pages are described:

> The sidebar names each page by what it does: **Analyze challenge** reads challenge files for
> flags and clues, **Hidden data (steg)** looks inside images, audio and video, **Decode text**
> undoes base64, hex and more, **Web challenges** checks sites you're allowed to test, and
> **Wordlists** gets wordlists. Under OSINT, **Username search** finds where a username or real
> name shows up, and **Links, IPs & CVEs** pulls them out of text and cleans them up. **Screen
> text & QR** reads text and QR codes from a screenshot. Under Linux, **Boot time** shows what
> slowed your last boot and **Machine overview** shows your machine on one screen. **Practice
> games** and **Rust practice** teach by fixing real problems in a sandbox. The commands keep
> their short names: `athena ctf`, `athena steg`, `athena osint`, `athena screen`, `athena system`
> and so on.

Anywhere the README names a page by its old title (the CTF page, the Steg page, the Screen page,
the System page), the new title should replace it.
