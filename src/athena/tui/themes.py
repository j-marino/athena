"""Colour schemes: Textual's built-in themes, plus your own in ~/.config/athena/themes/.

A theme of your own is a TOML file, like ~/.config/athena/themes/midnight.toml:

    primary = "#7aa2f7"
    secondary = "#bb9af7"
    accent = "#ff9e64"
    background = "#1a1b26"
    surface = "#24283b"
    panel = "#2f334d"
    foreground = "#c0caf5"
    success = "#9ece6a"
    warning = "#e0af68"
    error = "#f7768e"
    dark = true

Only primary is required. The file's name is the theme's name.
"""

import re
import tomllib

from rich.style import Style
from textual import on
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.color import Color, ColorParseError
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.theme import Theme
from textual.widgets import Label, OptionList
from textual.widgets.option_list import Option

from athena.core import settings

DEFAULT_THEME = "textual-dark"
_COLOUR_KEYS = (
    "primary",
    "secondary",
    "accent",
    "warning",
    "error",
    "success",
    "foreground",
    "background",
    "surface",
    "panel",
    "boost",
)
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,40}")


def themes_dir():
    return settings.config_dir() / "themes"


def load_user_themes() -> tuple[list[Theme], dict[str, str]]:
    """Your themes, and why any couldn't be loaded."""
    themes, problems = [], {}
    try:
        files = sorted(themes_dir().glob("*.toml"))
    except OSError:
        return [], {}
    for file in files:
        name = file.stem.casefold()
        try:
            if not _NAME.fullmatch(name):
                raise ValueError("use lowercase letters, numbers, - and _ in the file name")
            data = tomllib.loads(file.read_text(encoding="utf-8"))
            colours = {key: str(data[key]) for key in _COLOUR_KEYS if key in data}
            if "primary" not in colours:
                raise ValueError("it needs at least a primary colour")
            for key, value in colours.items():
                try:
                    Color.parse(value)
                except ColorParseError as exc:
                    raise ValueError(f"{key} = {value!r} isn't a colour") from exc
            themes.append(Theme(name=name, dark=bool(data.get("dark", True)), **colours))
        except (OSError, ValueError, tomllib.TOMLDecodeError, ColorParseError) as exc:
            problems[file.name] = str(exc)
    return themes, problems


def apply_saved_theme(app: App, requested: str | None = None) -> dict[str, str]:
    """Register your themes and switch to the saved one. Returns problems to report."""
    themes, problems = load_user_themes()
    for theme in themes:
        app.register_theme(theme)
    name = requested or settings.get("theme") or DEFAULT_THEME
    if name in app.available_themes:
        app.theme = name
    elif requested:
        problems["--theme"] = f"there's no theme called {name!r}"
    return problems


def _rich(value: str | None, fallback: str):
    """A theme colour as Rich understands it. Themes use Textual's names, like ansi_green."""
    if not value:
        return fallback
    try:
        return Color.parse(value).rich_color
    except ColorParseError:
        return fallback


def kind_styles(theme: Theme) -> dict[str, Style]:
    """Colours for each kind of finding, taken from the theme so they suit it."""

    return {
        "flag": Style(color=_rich(theme.success, "green"), bold=True),
        "clue": Style(color=_rich(theme.warning, "yellow")),
        "output": Style(color=_rich(theme.primary, "blue")),
        "tip": Style(color=_rich(theme.accent, "cyan")),
        "summary": Style(color=_rich(theme.secondary, "magenta")),
        "warning": Style(dim=True),
    }


class ThemeDialog(ModalScreen[None]):
    """Pick a colour scheme. Moving through the list previews it. Enter keeps it."""

    DEFAULT_CSS = """
    ThemeDialog { align: center middle; }
    ThemeDialog > Vertical {
        width: 50; height: auto; max-height: 90%; padding: 0 1; border: round $accent;
        background: $surface;
    }
    ThemeDialog OptionList { height: auto; max-height: 24; border: none; }
    ThemeDialog .hint { color: $text-muted; }
    """
    BINDINGS = [Binding("escape", "cancel", "Cancel")]

    # Holding an arrow key moves the highlight at once, but the theme only changes once you
    # pause: restyling the whole app for every theme passed over makes the list lag.
    PREVIEW_DELAY = 0.15

    def __init__(self) -> None:
        super().__init__()
        self._original = ""
        self._names: list[str] = []
        self._preview_timer = None

    def compose(self) -> ComposeResult:
        with Vertical() as box:
            box.border_title = "Colour scheme"
            yield OptionList(id="themes", markup=False)
            yield Label(
                f"Enter keeps it, Esc goes back. Add your own in {themes_dir()}.", classes="hint"
            )

    def on_mount(self) -> None:
        self._original = self.app.theme
        self._names = sorted(self.app.available_themes)
        options = self.query_one("#themes", OptionList)
        options.add_options(
            Option(f"{name}{'  (current)' if name == self._original else ''}")
            for name in self._names
        )
        options.highlighted = self._names.index(self._original)
        options.focus()

    @on(OptionList.OptionHighlighted, "#themes")
    def _preview(self, event: OptionList.OptionHighlighted) -> None:
        name = self._names[event.option_index]
        if self._preview_timer is not None:
            self._preview_timer.stop()
        self._preview_timer = self.set_timer(self.PREVIEW_DELAY, lambda: self._apply(name))

    def _apply(self, name: str) -> None:
        if self.app.theme != name:
            self.app.theme = name

    def _stop_preview(self) -> None:
        if self._preview_timer is not None:
            self._preview_timer.stop()
            self._preview_timer = None

    @on(OptionList.OptionSelected, "#themes")
    def _chosen(self, event: OptionList.OptionSelected) -> None:
        self._stop_preview()
        name = self._names[event.option_index]
        self.app.theme = name
        settings.set_value("theme", name)
        self.app.notify(f"Colour scheme: {name}", markup=False)
        self.dismiss(None)

    def action_cancel(self) -> None:
        self._stop_preview()
        self.app.theme = self._original
        self.dismiss(None)
