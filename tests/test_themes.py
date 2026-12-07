from athena.core import settings
from athena.core.registry import Discovery
from athena.tools.ctf import TOOL as CTF
from athena.tui.app import AthenaApp
from athena.tui.themes import ThemeDialog, kind_styles, load_user_themes, themes_dir


def write_theme(name, text):
    themes_dir().mkdir(parents=True, exist_ok=True)
    (themes_dir() / f"{name}.toml").write_text(text)


def test_your_themes_load_and_bad_ones_say_why():
    write_theme("midnight", 'primary = "#7aa2f7"\nbackground = "#1a1b26"\nsuccess = "#9ece6a"\n')
    write_theme("broken", 'primary = "not a colour"\n')
    write_theme("empty", "dark = true\n")
    themes, problems = load_user_themes()
    assert [theme.name for theme in themes] == ["midnight"]
    assert "isn't a colour" in problems["broken.toml"] and "primary" in problems["empty.toml"]


def test_finding_colours_follow_the_theme():
    from textual.theme import BUILTIN_THEMES

    styles = kind_styles(BUILTIN_THEMES["nord"])
    assert styles["flag"].bold and str(styles["flag"].color.triplet.hex).lower() == "#a3be8c"


async def test_choosing_a_theme_previews_saves_and_is_used_next_time():
    app = AthenaApp(Discovery(tools=[CTF]))
    async with app.run_test(size=(120, 40)) as pilot:
        assert app.theme == "textual-dark"
        await pilot.press("T")
        await pilot.pause()
        assert isinstance(app.screen, ThemeDialog)
        await pilot.press("down")
        await pilot.pause(0.4)  # The preview waits until you stop moving.
        previewed = app.theme
        assert previewed != "textual-dark"  # Moving previews it.
        await pilot.press("escape")
        await pilot.pause()
        assert app.theme == "textual-dark"  # Esc puts it back.
        await pilot.press("T")
        await pilot.pause()
        await pilot.press("down", "enter")
        await pilot.pause()
        chosen = app.theme
    assert settings.get("theme") == chosen
    again = AthenaApp(Discovery(tools=[CTF]))
    async with again.run_test(size=(120, 40)):
        assert again.theme == chosen


async def test_a_theme_can_be_given_for_one_session():
    write_theme("midnight", 'primary = "#7aa2f7"\n')
    app = AthenaApp(Discovery(tools=[CTF]), theme="midnight")
    async with app.run_test(size=(120, 40)):
        assert app.theme == "midnight"
    assert settings.get("theme") is None


async def test_every_builtin_theme_works_with_findings_on_screen():
    """The ANSI themes name colours like ansi_green, which once crashed the findings tables."""
    from textual.theme import BUILTIN_THEMES

    from athena.core.findings import Finding
    from athena.tools.web import TOOL as WEB

    app = AthenaApp(Discovery(tools=[CTF, WEB]))
    async with app.run_test(size=(120, 40)) as pilot:
        pane = app.query_one("#tool-ctf")
        pane._findings = [Finding("a", kind, "misc", kind) for kind in ("flag", "clue", "tip")]
        pane._rebuild()
        for name in BUILTIN_THEMES:
            app.theme = name
            await pilot.pause(0.25)
        assert app.theme == list(BUILTIN_THEMES)[-1]


async def test_holding_a_key_in_the_theme_list_previews_only_where_it_stops():
    app = AthenaApp(Discovery(tools=[CTF]))
    changes = []
    async with app.run_test(size=(120, 40)) as pilot:
        app.theme_changed_signal.subscribe(app, lambda theme: changes.append(theme.name))
        await pilot.press("T")
        await pilot.pause()
        await pilot.press(*["down"] * 8)
        await pilot.pause(0.4)
    assert len(changes) == 1
