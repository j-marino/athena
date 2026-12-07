"""The recipe library and run history dialogs, and the page for sections made only of recipes."""

import os
import shlex
import shutil
import subprocess
from pathlib import Path

from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Label, OptionList, Static
from textual.widgets.option_list import Option

from athena.core import history, recipes, sandbox
from athena.core.recipe_scan import RecipeScanError
from athena.core.sanitize import sanitize
from athena.tui.analysis import AnalysisPane
from athena.tui.widgets import ConfirmDialog, PromptDialog

_DIALOG_CSS = """
{name} {{ align: center middle; }}
{name} > Vertical {{
    width: 90%; height: 85%; padding: 0 1; border: round $accent; background: $surface;
}}
{name} .list {{ height: 2fr; border: round $primary; }}
{name} .list:focus {{ border: round $accent; }}
{name} .preview {{ height: 3fr; border: round $primary; padding: 0 1; }}
{name} .hint {{ height: auto; color: $text-muted; }}
"""


class RecipePane(AnalysisPane):
    """A section you made by adding a folder of recipes. It runs only those recipes."""

    PANEL_TITLE = "File or folder"
    HAS_FLAG_PREFIX = True
    ERRORS = (RecipeScanError,)

    def __init__(self, section: str) -> None:
        self.TOOL_NAME = section
        self.IDLE_MESSAGE = (
            f"Press p to enter a file or folder, and r to see the {recipes.section_title(section)} "
            "recipes. Challenge files are never run."
        )
        super().__init__(None)


class HistoryDialog(ModalScreen[history.Entry | None]):
    """Every recipe this section ran. Enter runs one again on the same file."""

    DEFAULT_CSS = _DIALOG_CSS.format(name="HistoryDialog")
    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("c", "clear", "Clear history"),
    ]

    def __init__(self, section: str) -> None:
        super().__init__()
        self._section = section
        self._entries: list[history.Entry] = []

    def compose(self) -> ComposeResult:
        with Vertical() as box:
            box.border_title = f"{recipes.section_title(self._section)} history"
            yield OptionList(id="entries", classes="list", markup=False)
            with VerticalScroll(classes="preview"):
                yield Static("", id="output", markup=False)
            yield Label(
                "Enter runs it again on the same file. c clears the history. Esc closes.",
                classes="hint",
            )

    def on_mount(self) -> None:
        self._reload()

    def _reload(self) -> None:
        self._entries = history.load(self._section)
        listing = self.query_one("#entries", OptionList)
        listing.clear_options()
        listing.add_options(
            Option(
                f"{entry.time.replace('T', ' ')}  {entry.title}  ·  {Path(entry.file).name}"
                f"  ·  {entry.status}"
            )
            for entry in self._entries
        )
        if self._entries:
            listing.highlighted = 0
            listing.focus()
        else:
            self.query_one("#output", Static).update("Nothing has run in this section yet.")

    @on(OptionList.OptionHighlighted, "#entries")
    def _preview(self, event: OptionList.OptionHighlighted) -> None:
        entry = self._entries[event.option_index]
        lines = [f"{entry.title} ({entry.recipe}), {entry.status}", f"File: {entry.file}", ""]
        lines += [f"$ {command}" for command in entry.commands]
        lines += ["", entry.output or "(no output)"]
        self.query_one("#output", Static).update(sanitize("\n".join(lines)))

    @on(OptionList.OptionSelected, "#entries")
    def _chosen(self, event: OptionList.OptionSelected) -> None:
        self.dismiss(self._entries[event.option_index])

    def action_clear(self) -> None:
        def answered(yes: bool | None) -> None:
            if yes:
                history.clear(self._section)
                self._reload()

        if self._entries:
            self.app.push_screen(ConfirmDialog("Clear this section's history?"), answered)

    def action_close(self) -> None:
        self.dismiss(None)


class RecipesDialog(ModalScreen[None]):
    """The section's recipes: see, edit, add and turn them on or off."""

    DEFAULT_CSS = _DIALOG_CSS.format(name="RecipesDialog")
    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("e", "edit", "Edit"),
        Binding("n", "new", "New"),
        Binding("t", "toggle", "On/off"),
        Binding("x", "remove", "Remove yours"),
    ]

    def __init__(self, section: str) -> None:
        super().__init__()
        self._section = section
        self._loaded = recipes.Section(section)
        self._rows: list[recipes.Recipe | tuple[str, str]] = []

    @property
    def _folder(self) -> Path:
        return recipes.user_dir() / self._section

    def compose(self) -> ComposeResult:
        with Vertical() as box:
            box.border_title = f"{recipes.section_title(self._section)} recipes"
            yield OptionList(id="recipes", classes="list", markup=False)
            with VerticalScroll(classes="preview"):
                yield Static("", id="recipe", markup=False)
            yield Label("", id="hint", classes="hint", markup=False)

    def on_mount(self) -> None:
        sandboxed = (
            "Recipes run in a sandbox with no network and no access to your files."
            if sandbox.available()
            else "bubblewrap isn't installed, so recipes are only shown as commands to try."
        )
        self.query_one("#hint", Label).update(
            f"e edits (a copy, for Athena's), n adds, t turns on or off, x removes yours. "
            f"Esc closes.\nYours are in {self._folder}. {sandboxed}"
        )
        self._reload()

    def _reload(self, select: str | None = None) -> None:
        self._loaded = recipes.load_section(self._section)
        self._rows = [*self._loaded.recipes, *self._loaded.problems.items()]
        listing = self.query_one("#recipes", OptionList)
        listing.clear_options()
        for row in self._rows:
            if isinstance(row, recipes.Recipe):
                state = "on " if row.enabled else "off"
                missing = row.missing_programs() + [
                    f"a {kind} wordlist" for kind in row.missing_wordlists()
                ]
                needs = f"  · needs {', '.join(missing)}" if missing else ""
                label = f"[{state}] {row.title}  ({row.name}, {row.origin}){needs}"
                listing.add_option(Option(label))
            else:
                listing.add_option(Option(f"[bad] {row[0]}"))
        if self._rows:
            names = [row.name if isinstance(row, recipes.Recipe) else "" for row in self._rows]
            listing.highlighted = names.index(select) if select in names else 0
            listing.focus()
        else:
            self.query_one("#recipe", Static).update("No recipes yet. Press n to add one.")

    def _current(self) -> recipes.Recipe | None:
        index = self.query_one("#recipes", OptionList).highlighted
        if index is None or index >= len(self._rows):
            return None
        row = self._rows[index]
        return row if isinstance(row, recipes.Recipe) else None

    @on(OptionList.OptionHighlighted, "#recipes")
    def _preview(self, event: OptionList.OptionHighlighted) -> None:
        row = self._rows[event.option_index]
        if not isinstance(row, recipes.Recipe):
            name, problem = row
            text = f"{name} can't be used:\n{problem}"
        else:
            text = "\n".join(
                [
                    row.title,
                    row.about,
                    "",
                    f"Runs on: {' '.join(sorted(row.when)) or 'any file'}",
                    f"Needs: {' '.join(row.needs) or 'nothing extra'}",
                    f"Time limit: {row.timeout} seconds",
                    f"File: {row.path}",
                    "",
                    row.body,
                ]
            )
        self.query_one("#recipe", Static).update(sanitize(text))

    def action_edit(self) -> None:
        recipe = self._current()
        if recipe is None:
            return
        if recipe.builtin:
            # Athena's recipe stays as it is. Yours, with the same name, replaces it.
            target = recipes.copy_for_editing(recipe)
        else:
            target = recipe.path
        self._edit(target, recipe.name)

    def action_new(self) -> None:
        def named(name: str | None) -> None:
            if not name:
                return
            name = name.removesuffix(recipes.SUFFIX)
            if not recipes.valid_recipe_name(name):
                self.notify("Use letters, numbers, dots, dashes and underscores.", markup=False)
                return
            target = self._folder / f"{name}{recipes.SUFFIX}"
            if not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(recipes.new_recipe_text(name.replace("-", " ").capitalize()))
            self._edit(target, name)

        self.app.push_screen(PromptDialog("Name for the new recipe, like find-zips:"), named)

    def action_toggle(self) -> None:
        recipe = self._current()
        if recipe is None:
            return
        marker = self._folder / f"{recipe.name}{recipes.DISABLED_SUFFIX}"
        if recipe.enabled:
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.touch()
        else:
            marker.unlink(missing_ok=True)
        self._reload(recipe.name)

    def action_remove(self) -> None:
        recipe = self._current()
        if recipe is None:
            return
        if recipe.builtin:
            self.notify("That's one of Athena's. Press t to turn it off instead.", markup=False)
            return
        after = "Athena's own version will be used again." if recipe.replaces_builtin else ""

        def answered(yes: bool | None) -> None:
            if yes:
                recipe.path.unlink(missing_ok=True)
                self._reload()

        self.app.push_screen(ConfirmDialog(f"Delete {recipe.path}? {after}"), answered)

    def _edit(self, file: Path, name: str) -> None:
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or _default_editor()
        if not editor:
            self.notify(f"Set $EDITOR, or edit {file} yourself.", markup=False, timeout=10)
            self._reload(name)
            return
        try:
            with self.app.suspend():
                subprocess.run([*shlex.split(editor), str(file)], check=False)
        except Exception:  # noqa: BLE001 - suspending isn't possible in every terminal
            self.notify(f"Couldn't open an editor. Edit {file} yourself.", markup=False)
        self.app.refresh()
        self._reload(name)

    def action_close(self) -> None:
        self.dismiss(None)


def _default_editor() -> str | None:
    return next((name for name in ("nano", "vim", "vi") if shutil.which(name)), None)
