import asyncio

from textual.widgets import ContentSwitcher, Input, OptionList, Static

from athena.core.browser import BrowserError
from athena.core.clipboard import ClipboardChange, ClipboardError
from athena.core.registry import Discovery
from athena.core.suggestion import COPY, OPEN_URL, Suggestion
from athena.core.tool import Tool
from athena.tui.app import AthenaApp
from athena.tui.assistant import WAITING_MESSAGE, AssistantPanel
from athena.tui.pane import ToolPane


class FakePane(ToolPane):
    def __init__(self):
        super().__init__()
        self.received = []

    def compose(self):
        yield Input(id="box")

    def receive(self, action, payload):
        self.received.append((action, payload))


def detect(text):
    return [
        Suggestion("two", "Send it", "handle", text, f"preview of {text}"),
        Suggestion("two", "Low", "handle", text, confidence="low"),
    ]


def tools(suggest=detect):
    return Discovery(
        tools=[
            Tool("one", "One", "", pane=FakePane),
            Tool("two", "Two", "", pane=FakePane, suggest=suggest),
        ]
    )


def watcher_of(*changes, stopped=None):
    stopped = stopped if stopped is not None else []

    async def watcher():
        try:
            for change in changes:
                yield change
            await asyncio.sleep(60)
        finally:
            stopped.append(True)

    return watcher


def make_app(*changes, discovery=None, stopped=None, **options):
    return AthenaApp(discovery or tools(), watcher=watcher_of(*changes, stopped=stopped), **options)


def panel(app):
    return app.query_one("#assistant", AssistantPanel)


def text_of(app, selector):
    return str(app.query_one(selector, Static).content)


def options(app):
    listing = panel(app).query_one(OptionList)
    return [listing.get_option_at_index(i).prompt for i in range(listing.option_count)]


COPIED = ClipboardChange(text="hello")


async def test_off_by_default_and_never_watches():
    started = []

    async def watcher():
        started.append(True)
        return
        yield

    app = AthenaApp(tools(), watcher=watcher)
    async with app.run_test() as pilot:
        await pilot.pause()
        assert not panel(app).display
    assert started == []


async def test_flag_starts_it_on_without_taking_focus():
    app = make_app(COPIED, assist=True)
    async with app.run_test() as pilot:
        await pilot.pause(0.1)
        assert panel(app).display
        assert app.focused is app.query_one("#tool-one")
        assert options(app) == ["Send it", "Maybe: Low"]
        assert "hello" in text_of(app, "#assistant-text")
        assert "preview of hello" in text_of(app, ".suggestion-preview")


async def test_key_turns_it_on_moves_to_it_then_turns_it_off():
    stopped = []
    app = make_app(COPIED, stopped=stopped)
    async with app.run_test() as pilot:
        await pilot.press("A")
        await pilot.pause(0.1)
        assert panel(app).display
        assert panel(app).has_focus_within
        await pilot.press("escape")
        assert app.focused is app.query_one("#tool-one")
        await pilot.press("A")
        assert panel(app).has_focus_within
        await pilot.press("A")
        await pilot.pause(0.1)
        assert not panel(app).display
        assert stopped == [True]


async def test_turning_off_forgets_what_was_copied():
    app = make_app(COPIED, assist=True)
    async with app.run_test() as pilot:
        await pilot.pause(0.1)
        await pilot.press("A", "A")
        await pilot.pause(0.1)
        assert text_of(app, "#assistant-text") == WAITING_MESSAGE
        assert options(app) == []


async def test_watcher_stops_when_the_app_quits():
    stopped = []
    app = make_app(COPIED, assist=True, stopped=stopped)
    async with app.run_test() as pilot:
        await pilot.pause(0.1)
    assert stopped == [True]


async def test_skipped_content_is_explained_and_clears_old_suggestions():
    skipped = ClipboardChange(skipped="Skipped: a password manager marked this as secret.")
    app = make_app(COPIED, skipped, assist=True)
    async with app.run_test() as pilot:
        await pilot.pause(0.1)
        assert "secret" in text_of(app, "#assistant-text")
        assert "hello" not in text_of(app, "#assistant-text")
        assert options(app) == []
        assert text_of(app, ".suggestion-preview") == ""


async def test_clipboard_failure_is_shown():
    async def watcher():
        raise ClipboardError("wl-paste isn't installed")
        yield

    app = AthenaApp(tools(), watcher=watcher, assist=True)
    async with app.run_test() as pilot:
        await pilot.pause(0.1)
        assert "wl-paste" in text_of(app, "#assistant-text")


async def test_a_failing_detector_does_not_stop_the_others():
    def broken(_text):
        raise RuntimeError("detector bug")

    discovery = Discovery(
        tools=[
            Tool("one", "One", "", pane=FakePane, suggest=broken),
            Tool("two", "Two", "", pane=FakePane, suggest=detect),
        ]
    )
    app = make_app(COPIED, discovery=discovery, assist=True)
    async with app.run_test() as pilot:
        await pilot.pause(0.1)
        assert options(app) == ["Send it", "Maybe: Low"]


async def test_choosing_a_suggestion_reaches_the_right_tool():
    app = make_app(COPIED)
    async with app.run_test() as pilot:
        await pilot.press("A")
        await pilot.pause(0.1)
        await pilot.press("enter")
        await pilot.pause()
        assert app.query_one("#pages", ContentSwitcher).current == "tool-two"
        assert app.query_one("#tool-two").received == [("handle", "hello")]
        assert app.query_one("#tool-one").received == []
        assert app.focused is app.query_one("#tool-two")


async def test_nothing_runs_until_a_suggestion_is_chosen():
    opened = []
    discovery = tools(lambda text: [Suggestion("two", "Open", OPEN_URL, "https://a.test/")])
    app = make_app(COPIED, discovery=discovery, assist=True, opener=opened.append)
    async with app.run_test() as pilot:
        await pilot.pause(0.1)
        assert opened == []
        await pilot.press("A", "enter")
        await pilot.pause()
    assert opened == ["https://a.test/"]


async def test_copy_and_open_stay_on_the_current_tool():
    copied = []
    discovery = tools(lambda text: [Suggestion("two", "Copy", COPY, "decoded")])
    app = make_app(COPIED, discovery=discovery, copier=copied.append)
    async with app.run_test() as pilot:
        await pilot.press("A")
        await pilot.pause(0.1)
        await pilot.press("enter")
        await pilot.pause()
        assert copied == ["decoded"]
        assert app.query_one("#pages", ContentSwitcher).current == "tool-one"
        assert "Copied" in text_of(app, "#assistant-status")


async def test_browser_failure_is_shown():
    def fail(_url):
        raise BrowserError("no browser")

    discovery = tools(lambda text: [Suggestion("two", "Open", OPEN_URL, "https://a.test/")])
    app = make_app(COPIED, discovery=discovery, opener=fail)
    async with app.run_test() as pilot:
        await pilot.press("A")
        await pilot.pause(0.1)
        await pilot.press("enter")
        await pilot.pause()
        assert "no browser" in text_of(app, "#assistant-status")


async def test_info_only_suggestion_does_nothing_when_chosen():
    discovery = tools(lambda text: [Suggestion("two", "Could be MD5", preview="hint")])
    app = make_app(COPIED, discovery=discovery)
    async with app.run_test() as pilot:
        await pilot.press("A")
        await pilot.pause(0.1)
        await pilot.press("enter")
        await pilot.pause()
        assert app.query_one("#pages", ContentSwitcher).current == "tool-one"


async def test_escape_sequences_in_copied_text_and_previews_are_removed():
    evil = "a\x1b[2Jb"
    discovery = tools(lambda text: [Suggestion("two", f"T{evil}", preview=f"P{evil}")])
    app = make_app(ClipboardChange(text=evil), discovery=discovery, assist=True)
    async with app.run_test() as pilot:
        await pilot.pause(0.1)
        assert "\x1b" not in text_of(app, "#assistant-text")
        assert "\x1b" not in text_of(app, ".suggestion-preview")
        assert "\x1b" not in str(options(app))


async def test_markup_in_copied_text_is_shown_literally():
    app = make_app(ClipboardChange(text="[red]x[/red]"), assist=True)
    async with app.run_test() as pilot:
        await pilot.pause(0.1)
        assert "[red]x[/red]" in text_of(app, "#assistant-text")


async def test_shared_text_is_analysed_only_while_on():
    app = make_app(discovery=tools())
    async with app.run_test() as pilot:
        pane = app.query_one("#tool-one")
        pane.share("from a qr", "QR code")
        await pilot.pause(0.1)
        assert options(app) == []
        await pilot.press("A")
        await pilot.pause(0.1)
        pane.share("from a qr", "QR code")
        await pilot.pause(0.1)
        assert "QR code: from a qr" in text_of(app, "#assistant-text")
        assert options(app) == ["Send it", "Maybe: Low"]


async def test_real_tools_work_together():
    change = ClipboardChange(text="666c61677b6865787d")
    app = AthenaApp(watcher=watcher_of(change), copier=lambda _text: None, assist=True)
    async with app.run_test(size=(140, 40)) as pilot:
        # The first copy has to load each tool's detector.
        for _ in range(100):
            await pilot.pause(0.05)
            if options(app):
                break
        assert "Decode hex" in options(app)
        assert "Flag? flag{hex}" in options(app)


async def test_real_osint_suggestion_fills_a_lookup_without_starting_it(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    change = ClipboardChange(text="follow @realgamer")
    app = AthenaApp(watcher=watcher_of(change), assist=True)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.pause(0.2)
        await pilot.press("A", "enter")
        await pilot.pause(0.1)
        assert app.query_one("#username", Input).value == "realgamer"
        assert not app.query_one("#usernames-tab")._lookup_active


async def test_copying_again_quickly_does_not_crash_the_panel():
    changes = [ClipboardChange(text=str(i)) for i in range(20)]
    discovery = tools(lambda text: [Suggestion("two", f"S{i}") for i in range(int(text) % 3 + 1)])
    app = make_app(*changes, ClipboardChange(skipped="Empty"), discovery=discovery, assist=True)
    async with app.run_test() as pilot:
        # Waits for the last change, since a busy machine can take longer than any fixed pause.
        for _ in range(100):
            if "Empty" in text_of(app, "#assistant-text"):
                break
            await pilot.pause(0.05)
        assert options(app) == []
        assert "Empty" in text_of(app, "#assistant-text")
