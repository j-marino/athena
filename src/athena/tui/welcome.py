"""The page shown when Athena starts."""

from textual.app import ComposeResult
from textual.containers import Center, VerticalScroll
from textual.widgets import Static

from athena.core.tool import Tool
from athena.tui.pane import ToolPane

# art pending
ART = r"""
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣀⣄⣀⡀⠀⠀⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠐⣶⣾⣿⣿⣿⣿⣿⣶⡆⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⢰⡏⢤⡎⣿⣿⢡⣶⢹⣧⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⣶⣶⣇⣸⣷⣶⣾⣿⠀⠀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⢨⣿⣿⣿⢟⣿⣿⣿⣿⣿⣧⡀⠀⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⣿⡏⣿⣿⣿⣿⣿⣿⣿⣿⡄⠀⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⣿⣿⣿⣜⠿⣿⣿⣿⣿⣿⣿⣿⡄⠀⠀
⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠐⣷⣿⡿⣷⣮⣙⠿⣿⣿⣿⣿⣿⡄⠀
⠀⠀⠠⢄⣀⡀⠀⠀⠀⠀⠀⠈⠫⡯⢿⣿⣿⣿⣶⣯⣿⣻⣿⣿⠀
⠀⠀⠤⢆⠆⠈⠉⠳⠤⣄⡀⠀⠀⠀⠙⢻⣿⣿⠿⠿⠿⢻⣿⠙⠇
⠠⠤⠀⣉⣁⣢⣄⣀⣀⣤⣿⠷⠦⠤⣠⡶⠿⣟⠀⠀⠀⠀⠻⡀⠀
⠀⠀⠔⠋⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠃⠃⠉⠉⠛⠛⠿⢷⡶⠀⠀

"""
BANNER = r"""
        __  .__
_____ _/  |_|  |__   ____   ____ _____
\__  \\   __\  |  \_/ __ \ /    \\__  \
 / __ \|  | |   Y  \  ___/|   |  \/ __ \_
(____  /__| |___|  /\___  >___|  (____  /
     \/          \/     \/     \/     \/
"""
TAGLINE = "Understand and improve your Linux machine, and learn as you go"
HELP = """\
Use the arrow keys in the sidebar to look around, and Enter to go in. Enter on a group's
name folds it away or opens it again, and so do the left and right arrows.
Press Tab to move around a page, A for the clipboard assistant, and T to change the colour
scheme. q quits."""


class WelcomePane(ToolPane):
    DEFAULT_CSS = """
    WelcomePane #welcome-scroll { height: 1fr; align-horizontal: center; }
    WelcomePane Center { height: auto; }
    WelcomePane .welcome-block { width: auto; height: auto; }
    WelcomePane #welcome-art { color: $primary; }
    WelcomePane #welcome-banner { color: $accent; text-style: bold; }
    WelcomePane #welcome-tagline { margin: 1 0; color: $text-muted; }
    WelcomePane #welcome-tools { margin-bottom: 1; }
    WelcomePane #welcome-help { color: $text-muted; }
    """

    def __init__(self, tools: list[Tool]) -> None:
        super().__init__()
        self._tools = tools

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="welcome-scroll"):
            with Center():
                yield Static(
                    ART.strip("\n"), id="welcome-art", classes="welcome-block", markup=False
                )
            with Center():
                yield Static(
                    BANNER.strip("\n"), id="welcome-banner", classes="welcome-block", markup=False
                )
            with Center():
                yield Static(TAGLINE, id="welcome-tagline", classes="welcome-block", markup=False)
            with Center():
                yield Static(
                    self._tool_list(), id="welcome-tools", classes="welcome-block", markup=False
                )
            with Center():
                yield Static(HELP, id="welcome-help", classes="welcome-block", markup=False)

    def _tool_list(self) -> str:
        shown = [tool for tool in self._tools if tool.pane is not None]
        width = max((len(tool.title) for tool in shown), default=0)
        return "\n".join(f"{tool.title:<{width}}  {tool.description}" for tool in shown)
