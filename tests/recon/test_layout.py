"""How recon looks to a person: core's report layout, with the JSON left exactly as it was.

`fixtures/layout-snapshot.json` was made from the synthetic BadUSB tree with every probe missing,
so it has findings and checks that didn't run in every section. `layout-report*.json` are the
`--json --stable` output for it from before recon moved to `athena.core.report_view`. The layout
must never change a byte of them.
"""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover

FIXTURES = Path(__file__).parent / "fixtures"
SNAPSHOT = FIXTURES / "layout-snapshot.json"
runner = CliRunner()


def run(*arguments: str) -> str:
    result = runner.invoke(
        build_app(discover()), ["recon", *arguments, "--from-snapshot", str(SNAPSHOT)]
    )
    assert result.exit_code == 0, result.output
    return result.stdout


@pytest.mark.parametrize(
    ("arguments", "saved"),
    [((), "layout-report.json"), (("usb",), "layout-report-usb.json")],
)
def test_the_json_is_byte_for_byte_what_it_was(arguments, saved):
    assert run(*arguments, "--json", "--stable") == (FIXTURES / saved).read_text()


@pytest.mark.parametrize("option", ["--brief", "--details"])
def test_the_layout_options_never_change_the_json(option):
    assert run("--json", "--stable", option) == (FIXTURES / "layout-report.json").read_text()


def test_the_text_has_the_report_layout():
    printed = run()
    lines = printed.splitlines()
    assert lines[0] == "Recon: 1 thing to fix (1 urgent), 3 for your information, 8 couldn't check."
    assert lines[1].startswith("Key: URGENT = act on this soon, UNKNOWN = couldn't check")
    assert printed.isascii() and "\x1b" not in printed
    # assert all(len(line) <= 160 and line == line.rstrip() for line in lines)
    for heading in ("== Hardware ", "== Connections ", "== Radio "):
        assert heading in printed
    assert "1 urgent, 2 unknown, 2 info ==" in printed
    assert "  URGENT   A drive that can also type" in printed
    # Info items are one line each in the whole report, and explained in a section's own.
    assert "  INFO     1 USB device: 0 built in, 1 plugged in" in printed
    assert "Saw: 1 USB controller" not in printed
    assert "Add --details for every explanation and command." in printed


def test_saw_means_and_do_stay_apart_with_commands_on_their_own_lines():
    lines = run("usb").splitlines()
    start = next(n for n, line in enumerate(lines) if "A drive that can also type" in line)
    block = lines[start : start + 20]
    saw = next(n for n, line in enumerate(block) if line.startswith(" " * 11 + "Saw: "))
    means = next(n for n, line in enumerate(block) if line.startswith(" " * 11 + "Means: "))
    do = next(n for n, line in enumerate(block) if line.startswith(" " * 11 + "Do: "))
    step = next(n for n, line in enumerate(block) if line.startswith(" " * 11 + "> "))
    assert saw < means < do < step
    assert block[step + 1] == " " * 13 + "$ cat /proc/bus/input/devices"


def test_what_could_not_be_checked_is_named_in_words_never_by_id():
    printed = run()
    assert "UNKNOWN  Whether USBGuard is on" in printed
    assert "systemctl isn't installed" in " ".join(printed.split())
    assert "recon.hardware" not in printed and "recon.radio" not in printed


def test_brief_leaves_out_only_the_info_items():
    printed = run("--brief")
    assert "URGENT   A drive that can also type" in printed
    assert "UNKNOWN  Whether USBGuard is on" in printed
    assert not any(line.startswith("  INFO ") for line in printed.splitlines())
    assert "3 INFO items aren't shown. Leave out --brief to see them." in printed
    assert printed.splitlines()[0] == run().splitlines()[0]


async def test_the_page_lists_findings_in_the_same_layout(monkeypatch):
    import json

    from textual.app import App
    from textual.widgets import Collapsible

    from athena.domains.recon import report
    from athena.tools.recon.pane import ReconPane

    saved = json.loads(SNAPSHOT.read_text())
    monkeypatch.setattr(report, "collect", lambda chosen, options=None: saved)

    class Host(App):
        def compose(self):
            yield ReconPane()

    app = Host()

    def screen() -> str:
        return "\n".join(strip.text for strip in app.screen._compositor.render_strips())

    async with app.run_test(size=(100, 60)) as pilot:
        for _ in range(60):
            await pilot.pause(0.05)
            if "Recon:" in screen():
                break
        shown = screen()
        assert "Recon: 1 thing to fix (1 urgent)" in shown and "── Hardware " in shown
        assert "URGENT   A drive that can also type" in shown
        folds = list(app.query(Collapsible))
        assert folds and all(fold.collapsed for fold in folds)
        assert "New USB devices are trusted" not in shown
