"""Recon's skeleton (phase R0): every section says it isn't built, and claims nothing."""

import json

import pytest
from rich.text import Text
from typer.testing import CliRunner

from athena.cli import build_app
from athena.contract import SCHEMA
from athena.core.registry import discover
from athena.domains.recon import report, section
from athena.domains.recon.sections import DEFAULT, SECTIONS
from athena.safety import probe

runner = CliRunner()


# Sections that are built, and so have tests of their own instead.
BUILT = {"connections"}


@pytest.mark.parametrize(
    ("arguments", "sections"),
    [
        ([], DEFAULT),
        (["usb"], ("hardware",)),
        (["radio"], ("radio",)),
        (["public"], ("public",)),
    ],
)
def test_each_section_says_it_was_not_checked(arguments, sections):
    result = runner.invoke(build_app(discover()), ["recon", *arguments, "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["schema"] == SCHEMA and data["command"]["tool"] == "recon"
    stubs = [name for name in sections if name not in BUILT]
    checks = [check for check in data["checks"] if check["id"].count(".") == 1]
    assert [check["id"] for check in checks] == sorted(f"recon.{n}" for n in stubs)
    assert {check["status"] for check in checks} == {"skipped"}
    assert data["status"] == "partial"
    assert not [
        f
        for f in data["findings"]
        if not f["rule"].startswith(("recon.net", "recon.vpn", "recon.dns"))
    ]


@pytest.mark.parametrize("arguments", [["usb", "found"], ["usb", "image", "found.img"]])
def test_the_found_stick_commands_are_stubs(arguments):
    result = runner.invoke(build_app(discover()), ["recon", *arguments, "--json"])
    data = json.loads(result.stdout)
    assert data["status"] == "partial" and data["checks"][0]["status"] == "skipped"
    text = runner.invoke(build_app(discover()), ["recon", *arguments]).stdout
    assert "isn't built yet" in text


def test_the_text_output_never_claims_a_check():
    text = runner.invoke(build_app(discover()), ["recon"]).stdout
    assert "isn't built yet" in text and "Nothing unusual" not in text


def test_a_saved_snapshot_gives_the_same_report(tmp_path):
    saved = tmp_path / "snap.json"
    app = build_app(discover())
    first = runner.invoke(app, ["recon", "--json", "--stable", "--save-snapshot", str(saved)])
    again = runner.invoke(app, ["recon", "--json", "--stable", "--from-snapshot", str(saved)])
    assert first.stdout == again.stdout
    assert oct(saved.stat().st_mode & 0o777) == "0o600"


def test_a_bad_snapshot_is_refused(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "something/1"}))
    result = runner.invoke(build_app(discover()), ["recon", "--json", "--from-snapshot", str(bad)])
    assert result.exit_code == 1 and json.loads(result.stdout)["status"] == "error"


def test_every_section_has_the_shared_shape():
    for name, module in SECTIONS.items():
        assert module.NAME == name and module.TITLE
        findings, checks = module.judge(module.collect())
        assert isinstance(module.card(findings, checks), list)
        assert all(check.id.startswith(f"recon.{name}") for check in checks)


def test_public_is_never_part_of_the_default():
    assert "public" not in DEFAULT
    cards = report.cards(report.judge(report.collect(DEFAULT)))
    public = next(card for card in cards if card.name == "public")
    assert public.state == section.NOT_CHECKED


def test_states_never_say_checked_without_a_check():
    from athena.contract import Check

    assert section.state([]) == section.NOT_CHECKED
    assert section.state([Check("a", "skipped")]) == section.NOT_CHECKED
    assert section.state([Check("a", "ran"), Check("b", "failed")]) == section.PARTLY
    assert section.state([Check("a", "ran")]) == section.CHECKED


def test_recon_probes_are_fixed_and_never_transmit():
    for argv, timeout in probe.RECON.items():
        assert argv in probe.ALLOWED and probe.TIMEOUTS[argv] == timeout
        assert 0 < timeout <= 15
        assert "bluetoothctl" not in argv and "yes" not in argv
        if "wifi" in argv:
            assert argv[-2:] == ("--rescan", "no")
    names = ("nmcli", "-t", "-f", "TYPE,AUTOCONNECT", "connection", "show")
    assert names in probe.ALLOWED and "NAME" not in names[3]
    assert ("usbguard", "list-devices") in probe.ROOT_ALLOWED
    assert not any(argv[0] == "usbguard" for argv in probe.ALLOWED)
    assert not any(argv[0] == "bluetoothctl" for argv in probe.ALLOWED | probe.ROOT_ALLOWED)


def test_a_probe_without_a_timeout_uses_its_own(monkeypatch):
    seen = []
    monkeypatch.setattr(probe, "_execute", lambda argv, timeout: seen.append(timeout))
    probe.run(("boltctl", "list"))
    probe.run(("uname", "-r"))
    probe.run(("uname", "-r"), 3)
    assert seen == [probe.RECON_TIMEOUT, probe.DEFAULT_TIMEOUT, 3]


async def test_the_page_shows_four_cards_and_untrusted_text_stays_plain(monkeypatch):
    from textual.app import App

    from athena.domains.recon import connections
    from athena.tools.recon.pane import ReconCard, ReconPane

    # The real read takes most of a second for the firewall, longer on a busy test machine.
    monkeypatch.setattr(connections, "collect", lambda: {})

    class Host(App):
        def compose(self):
            yield ReconPane()

    app = Host()

    def screen() -> str:
        return "\n".join(strip.text for strip in app.screen._compositor.render_strips())

    async with app.run_test(size=(100, 40)) as pilot:
        for _ in range(60):
            await pilot.pause(0.05)
            if "Not built" in screen():
                break
        assert "Not built yet" in screen() and "couldn't check" in screen()
        cards = list(app.query(ReconCard))
        assert [card.section for card in cards] == ["hardware", "connections", "radio", "public"]
        planted = section.Card("hardware", "Hardware", ("[bold]Keyboard\x1b[31m",), "checked")
        cards[0].show(planted)
        await pilot.pause()
        assert "[bold]Keyboard" in screen() and "\x1b" not in screen()
        cards[1].focus()
        await pilot.press("enter")
        await pilot.pause()
        assert cards[1].has_class("chosen")
        assert "Connections isn't built yet" not in screen()
        assert "Radio isn't built yet" not in screen()


def test_rendered_finding_text_is_never_markup():
    from athena.domains.recon import render

    finding = section.finding(
        "recon.usb.example", "x", "high", "possible", "test", "[bold]USB DISK", "Saw: [red]x"
    )
    lines = list(render.finding_lines(finding))
    assert all(isinstance(line, Text) for line in lines)
    assert lines[0].plain == "[bold]USB DISK" and "[red]x" in lines[1].plain


def _host():
    from textual.app import App

    from athena.tools.recon.pane import ReconPane

    class Host(App):
        def compose(self):
            yield ReconPane()

    return Host()


async def test_the_guide_and_lookup_keys_say_they_are_not_built():
    from athena.tools.recon.pane import ReconPane

    app = _host()
    async with app.run_test(size=(100, 40)) as pilot:
        app.query_one(ReconPane).focus()
        await pilot.press("u")
        await pilot.press("p")
        await pilot.pause()
        messages = [note.message for note in app._notifications]
        assert any("guide isn't built" in text for text in messages)
        assert any("nothing was contacted" in text for text in messages)


async def test_a_section_can_ask_to_be_read_again_while_the_page_is_open(monkeypatch):
    from athena.domains.recon import connections, hardware

    reads = []
    # Connections reads the firewall, which takes most of a second. Not what this test is about.
    monkeypatch.setattr(connections, "collect", lambda: {})
    monkeypatch.setattr(hardware, "REFRESH_SECONDS", 0.05, raising=False)
    monkeypatch.setattr(hardware, "collect", lambda: reads.append(1) or {"built": False})
    app = _host()
    async with app.run_test(size=(100, 40)) as pilot:
        await pilot.pause(0.6)
    assert len(reads) >= 3
