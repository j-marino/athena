"""Core's report layout, which every big report uses (`athena.core.report_view`)."""

from io import StringIO

from rich.console import Console

from athena.contract import Action, Check, Finding
from athena.core import report_view as rv

SECTIONS = {"doors": "Doors", "windows": "Windows"}
WORDS = rv.Words(
    subject="This house",
    names={"doors.back": "whether the back door is locked"},
    reasons={"needs_key": "it needs a key"},
)


def finding(rule, severity, title, detail="What it means, and what to try.", *actions):
    return Finding(rule, title, "test", severity, "certain", "Looked.", title, detail, (), actions)


def view(*findings, checks=(), words=WORDS, merged=None):
    return rv.build(
        SECTIONS,
        ((f.rule.split(".")[0], f) for f in findings),
        ((c.id.split(".")[0], c) for c in checks),
        words,
        merged,
    )


def text(shown, width=80, **options):
    return rv.to_text(rv.renderables(shown, **options), width)


def rows(printed):
    """The lines that start with a status word."""
    return [line for line in printed.splitlines() if line.startswith("  ") and line[2] != " "]


def test_items_go_worst_first_within_a_section_and_sections_keep_their_order():
    shown = view(
        finding("windows.open", "medium", "A window is open"),
        finding("doors.fine", "info", "The front door is shut"),
        finding("doors.low", "low", "The porch light is off"),
        finding("doors.high", "high", "The back door is open"),
        finding("doors.medium", "medium", "The side door sticks"),
        checks=[Check("doors.back", "skipped", "needs_key")],
    )
    printed = text(shown)
    words = [row.split()[0] for row in rows(printed)]
    assert words == ["URGENT", "FIX", "NOTE", "UNKNOWN", "OK", "FIX"]
    assert printed.index("== Doors ") < printed.index("== Windows ")


def test_the_summary_and_each_heading_count_what_they_hold():
    shown = view(
        finding("doors.a", "high", "Very bad"),
        finding("doors.b", "medium", "Bad"),
        finding("windows.c", "low", "Worth knowing"),
        finding("windows.d", "info", "Fine"),
        checks=[Check("doors.back", "failed", "needs_key"), Check("doors.ok", "ran")],
    )
    lines = text(shown, width=120).splitlines()
    assert lines[0] == (
        "This house: 2 things to fix (1 urgent), 1 worth knowing, 1 fine, 1 couldn't check."
    )
    assert lines[1].startswith("Key: URGENT = act on this soon, FIX = worth fixing")
    doors = next(line for line in lines if line.startswith("== Doors "))
    assert doors.endswith(" 1 urgent, 1 fix, 1 unknown ==")
    windows = next(line for line in lines if line.startswith("== Windows "))
    assert windows.endswith(" 1 note, 1 ok ==")


def test_details_wrap_under_the_title_at_80_columns_and_keep_saw_means_do_apart():
    long = "This sentence is long enough to wrap more than once at eighty columns. " * 3
    detail = (
        f"Saw: {long.strip()}\n  - a list item that is also long enough to wrap once it gets "
        f"to the end of the line\nMeans: {long.strip()}\nDo: lock it."
    )
    step = Action("a1", "Lock the door", ("lock", "--door", "back"))
    printed = text(view(finding("doors.x", "medium", "The door is open", detail, step)))
    lines = printed.splitlines()
    assert all(len(line) <= 80 and line == line.rstrip() for line in lines)
    start = next(n for n, line in enumerate(lines) if "The door is open" in line)
    assert lines[start].index("The door") == rv.BODY == 11
    body = lines[start + 1 :]
    assert body[0].startswith(" " * 11 + "Saw: This sentence")
    # The list item keeps its indent, and wraps under its own text, after the "- ".
    item = next(n for n, line in enumerate(body) if line.strip().startswith("- a list item"))
    assert body[item].index("-") == 13 and body[item + 1].index("end of the line") == 15
    means = next(n for n, line in enumerate(body) if "Means:" in line)
    assert body[means].startswith(" " * 11 + "Means: ")
    assert all(line[:11].isspace() for line in body[: means + 4] if line)
    # What to do comes after what it means, with the command on a line of its own.
    do = next(n for n, line in enumerate(body) if "Do: lock it." in line)
    assert do > means
    assert body[do + 1] == " " * 11 + "> Lock the door:"
    assert body[do + 2] == " " * 13 + "$ lock --door back"


def test_piped_and_no_color_output_is_ascii_and_a_colour_terminal_gets_colour():
    shown = view(
        finding("doors.a", "high", "Very bad"),
        checks=[Check("doors.back", "skipped", "needs_key")],
    )
    printed = text(shown)
    assert printed.isascii() and "\x1b" not in printed and "== Doors " in printed
    out = StringIO()
    console = Console(file=out, force_terminal=True, no_color=True, width=80)
    for part in rv.renderables(shown):
        console.print(part)
    assert out.getvalue().isascii() and "URGENT" in out.getvalue()
    out = StringIO()
    console = Console(file=out, force_terminal=True, color_system="standard", width=80)
    for part in rv.renderables(shown):
        console.print(part)
    assert "\x1b[" in out.getvalue() and "──" in out.getvalue()
    # Colour is never the only signal: the words are the same with or without it.
    assert "URGENT" in out.getvalue() and "UNKNOWN" in out.getvalue()


def test_brief_hides_only_fine_items_and_never_what_could_not_be_checked():
    shown = view(
        finding("doors.a", "medium", "Bad"),
        finding("doors.b", "info", "Fine one"),
        finding("windows.c", "info", "Fine two"),
        checks=[Check("windows.latch", "skipped", "needs_key")],
    )
    brief = text(shown, brief=True)
    assert "FIX      Bad" in brief and "UNKNOWN" in brief
    assert "Fine one" not in brief and "Fine two" not in brief
    assert "2 fine items aren't shown. Leave out --brief to see them." in brief
    assert brief.splitlines()[0] == text(shown).splitlines()[0], "the counts don't change"
    # A section with only fine items is left out, heading and all.
    only_fine = view(finding("doors.b", "info", "Fine one"), finding("windows.a", "low", "Note"))
    assert "== Doors" not in text(only_fine, brief=True)
    assert "1 fine item isn't shown." in text(only_fine, brief=True)


def test_notes_and_fine_items_are_one_line_unless_details():
    shown = view(
        finding("doors.a", "low", "Small thing", "A note's explanation."),
        finding("doors.b", "info", "Fine thing", "A fine item's explanation."),
        finding("doors.c", "medium", "Bad thing", "A fix's explanation."),
    )
    short = text(shown)
    assert "A fix's explanation." in short
    assert "A note's explanation." not in short and "A fine item's explanation." not in short
    full = text(shown, details=True)
    assert "A note's explanation." in full and "A fine item's explanation." in full


def test_what_could_not_be_checked_is_in_words_and_ids_are_never_shown():
    shown = view(
        checks=[
            Check("doors.back", "skipped", "needs_key"),
            Check("windows.new_thing", "failed", "made_up_reason"),
        ]
    )
    printed = text(shown)
    assert "UNKNOWN  Whether the back door is locked" in printed
    assert "Not checked, because it needs a key." in printed
    assert "UNKNOWN  One of the checks in this section" in printed
    assert "Not checked, because it couldn't be read." in printed
    for hidden in ("doors.back", "needs_key", "new_thing", "made_up_reason"):
        assert hidden not in printed


def test_a_tool_whose_reasons_are_sentences_shows_them_as_they_are():
    words = rv.Words(names={"doors.back": "the back door"}, plain_reasons=True)
    broken = Check("doors.back", "failed", "The key [bold]broke\x1b[31m.")
    shown = view(checks=[broken], words=words)
    printed = text(shown)
    assert "UNKNOWN  The back door" in printed
    assert "The key [bold]broke" in printed and "\x1b" not in printed


def test_a_merged_check_joins_its_finding_and_makes_it_unknown():
    shown = view(
        finding("doors.front", "info", "The front door is shut"),
        checks=[Check("doors.back", "failed", "needs_key")],
        merged={"doors.back": "doors.front"},
    )
    printed = text(shown)
    [row] = rows(printed)
    assert row.split()[0] == "UNKNOWN" and "The front door is shut" in row
    joined = " ".join(printed.split())
    assert "Couldn't check whether the back door is locked, because it needs a key." in joined
    assert shown.counts["unknown"] == 1 and shown.counts["ok"] == 0


def test_info_can_mean_something_seen_and_commands_can_be_quoted_for_a_shell():
    words = rv.Words(
        subject="Recon",
        fine="info",
        info_meaning="nothing wrong, for your information",
        info_count="for your information",
        shell_quote=True,
    )
    step = Action("a1", "Write it down", ("sh", "-c", "echo hi > notes.txt"))
    shown = view(finding("doors.a", "info", "Seen", "Saw: a door.", step), words=words)
    printed = text(shown, details=True)
    assert printed.splitlines()[0] == "Recon: Nothing to fix, 1 for your information."
    assert "INFO = nothing wrong, for your information" in printed
    assert "INFO     Seen" in printed
    assert "$ sh -c 'echo hi > notes.txt'" in printed
    assert "1 INFO item isn't shown." in text(shown, brief=True)


def test_text_from_a_report_is_never_read_as_markup():
    shown = view(finding("doors.a", "high", "[bold red]Title", "Saw: [link=x]detail\x1b[2J"))
    lines = rv.item_lines(shown.sections[0].items[0])
    assert lines[0].plain.split(maxsplit=1) == ["URGENT", "[bold red]Title"]
    assert "[link=x]detail" in lines[1].plain and "\x1b" not in lines[1].plain


async def test_the_page_folds_away_what_is_fine_and_keeps_open_what_a_person_opened():
    from textual.app import App
    from textual.widgets import Collapsible

    from athena.tui.report_view import ReportView

    shown = view(finding("doors.a", "medium", "Bad"), finding("doors.b", "info", "Fine one"))

    class Host(App):
        def compose(self):
            yield ReportView(summary_id="summary")

    app = Host()
    async with app.run_test(size=(100, 30)) as pilot:
        page = app.query_one(ReportView)
        await page.show(shown)
        await pilot.pause()
        screen = "\n".join(strip.text for strip in app.screen._compositor.render_strips())
        assert "This house:" in screen and "── Doors " in screen and "FIX      Bad" in screen
        [fold] = app.query(Collapsible)
        assert fold.collapsed and "Fine one" not in screen
        fold.collapsed = False
        await pilot.pause()
        again = view(finding("doors.a", "medium", "Worse"), finding("doors.b", "info", "Fine one"))
        await page.show(again)
        await pilot.pause()
        [fold] = app.query(Collapsible)
        assert not fold.collapsed
        screen = "\n".join(strip.text for strip in app.screen._compositor.render_strips())
        assert "Worse" in screen and "Fine one" in screen
