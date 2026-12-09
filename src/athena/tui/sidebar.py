"""The sidebar: every page, grouped by the part that provides it, with groups that fold away.

Groups come from what each installed part declares (`Part.tools`, and its `recipes/` folders),
never from importing a part, so the shell works the same with no parts installed. A part with
only one page gets no heading, since a heading over a single row only adds noise. Pages no part
owns, like Ask, come first without a heading. Recipe folders a person made go under "Your recipes".
"""

import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from rich.text import Text
from textual.binding import Binding
from textual.message import Message
from textual.widgets import OptionList
from textual.widgets.option_list import Option, OptionDoesNotExist

from athena.core import parts

HEADER_PREFIX = "group:"
USER_RECIPES = "your-recipes"
OPEN_MARK = "▾"
FOLDED_MARK = "▸"


@dataclass(frozen=True)
class Page:
    name: str
    title: str


@dataclass
class Group:
    # An empty name means pages shown on their own, without a heading.
    name: str
    title: str
    pages: list[Page] = field(default_factory=list)


@dataclass(frozen=True)
class Owner:
    """What one part declares it owns, read from its PART."""

    name: str
    title: str
    tools: tuple[str, ...] = ()
    sections: tuple[str, ...] = ()


def installed_owners() -> list[Owner]:
    """The installed parts, in the order Athena's catalogue lists them, then any others by name."""
    order = list(parts.catalogue())
    found = []
    for part in parts.installed().parts:
        recipes = part.root / "recipes"
        try:
            sections = tuple(sorted(entry.name for entry in recipes.iterdir() if entry.is_dir()))
        except OSError:
            sections = ()
        found.append(Owner(part.name, part.title, tuple(part.tools), sections))
    rank = {name: index for index, name in enumerate(order)}
    found.sort(key=lambda owner: (rank.get(owner.name, len(rank)), owner.name))
    return merged(found, parts.sidebar_groups())


def merged(owners: list[Owner], groups: dict[str, tuple[str, tuple[str, ...]]]) -> list[Owner]:
    """Put parts that share a heading under it, where the first of them would have been.

    A heading's pages follow the order its parts are listed in, then each part's own order.
    """
    result: list[Owner] = []
    placed: set[str] = set()
    for owner in owners:
        group = next(
            (name for name, (_t, members) in groups.items() if owner.name in members), None
        )
        if group is None:
            result.append(owner)
            continue
        if group in placed:
            continue
        placed.add(group)
        title, members = groups[group]
        inside = sorted(
            (other for other in owners if other.name in members),
            key=lambda other: members.index(other.name),
        )
        tools = tuple(tool for other in inside for tool in other.tools)
        sections = tuple(section for other in inside for section in other.sections)
        result.append(Owner(group, title, tools, sections))
    return result


def arrange(pages: Sequence[Page], owners: Iterable[Owner], sections: Iterable[str] = ()) -> list:
    """Sort pages into groups. `sections` are the pages that are recipe folders, not tools."""
    sections = set(sections)
    owners = list(owners)
    loose = Group("", "")
    by_part = {owner.name: Group(owner.name, owner.title) for owner in owners}
    yours = Group(USER_RECIPES, "Your recipes")
    for page in pages:
        owner = next((o for o in owners if _owns(o, page.name, page.name in sections)), None)
        if owner is not None:
            by_part[owner.name].pages.append(page)
        elif page.name in sections:
            yours.pages.append(page)
        else:
            loose.pages.append(page)
    for owner in owners:
        # A part's own order is the one it chose, like CTF before Steg.
        position: dict[str, int] = {}
        for name in (*owner.tools, *owner.sections):
            position.setdefault(name, len(position))
        by_part[owner.name].pages.sort(key=lambda page: position.get(page.name, len(position)))
    groups = [loose, *by_part.values(), yours]
    result: list[Group] = []
    for group in groups:
        if not group.pages:
            continue
        if group.name and len(group.pages) == 1:
            # One page needs no heading. It's shown on its own, where its group would be.
            result.append(Group("", "", list(group.pages)))
        else:
            result.append(group)
    return result


def _owns(owner: Owner, name: str, is_section: bool) -> bool:
    return name in (owner.sections if is_section else owner.tools)


# A held arrow key repeats about every 30 to 50 ms. Two moves this close together count as held.
REPEAT_SECONDS = 0.12


class Sidebar(OptionList):
    """An option list with group headings. Enter on a heading folds or unfolds it."""

    BINDINGS = [
        Binding("left", "fold", "Fold group", show=False),
        Binding("right", "unfold", "Unfold group", show=False),
    ]

    class Folded(Message):
        """Sent when a group is folded or unfolded, so the choice can be remembered."""

        def __init__(self, folded: frozenset[str]) -> None:
            super().__init__()
            self.folded = folded

    def __init__(self, groups: list[Group], folded: Iterable[str] = (), **kwargs) -> None:
        super().__init__(markup=False, **kwargs)
        self._groups = groups
        named = {group.name for group in groups if group.name}
        self._folded = {name for name in folded if name in named}
        self._rows: list[tuple[Group, Page | None]] = []
        self._moves = (0.0, 0.0)
        self._fill()

    @property
    def held(self) -> bool:
        """Whether the last move came from an arrow key held down, rather than one press."""
        previous, last = self._moves
        if not previous:
            return False
        # A move made by code, like opening a suggestion's page, comes long after any key.
        recent = time.monotonic() - last < REPEAT_SECONDS
        return recent and last - previous < REPEAT_SECONDS

    def _moved_by_key(self) -> None:
        self._moves = (self._moves[1], time.monotonic())

    def action_cursor_down(self) -> None:
        self._moved_by_key()
        super().action_cursor_down()

    def action_cursor_up(self) -> None:
        self._moved_by_key()
        super().action_cursor_up()

    @property
    def folded(self) -> frozenset[str]:
        return frozenset(self._folded)

    def page_names(self) -> list[str]:
        """Every page, in sidebar order, whether its group is folded or not."""
        return [page.name for group in self._groups for page in group.pages]

    def first_page(self) -> str | None:
        """The page to open on: the first one showing, or the first of all if every group is
        folded."""
        shown = [page.name for _group, page in self._rows if page is not None]
        return next(iter(shown or self.page_names()), None)

    def _fill(self, keep: str | None = None) -> None:
        self._rows = []
        options = []
        for group in self._groups:
            if group.name:
                options.append(Option(self._heading(group), id=HEADER_PREFIX + group.name))
                self._rows.append((group, None))
                if group.name in self._folded:
                    continue
            for page in group.pages:
                # The list is made with markup off, so a title is never read as markup.
                indent = "  " if group.name else ""
                options.append(Option(indent + page.title, id=page.name))
                self._rows.append((group, page))
        with self.prevent(OptionList.OptionHighlighted):
            self.clear_options()
            self.add_options(options)
            if keep is not None:
                index = self._index_of(keep)
                if index is not None:
                    self.highlighted = index

    def _heading(self, group: Group) -> Text:
        if group.name in self._folded:
            return Text(f"{FOLDED_MARK} {group.title} ({len(group.pages)})", style="bold")
        return Text(f"{OPEN_MARK} {group.title}", style="bold")

    def _index_of(self, option_id: str) -> int | None:
        try:
            return self.get_option_index(option_id)
        except OptionDoesNotExist:
            return None

    def _current(self) -> tuple[Group, Page | None] | None:
        if self.highlighted is None or not 0 <= self.highlighted < len(self._rows):
            return None
        return self._rows[self.highlighted]

    def set_folded(self, name: str, folded: bool) -> None:
        if not name or (name in self._folded) == folded:
            return
        current = self._current()
        if folded:
            self._folded.add(name)
        else:
            self._folded.discard(name)
        keep = None
        if current is not None:
            group, page = current
            # Folding hides the highlighted page, so the highlight moves to its heading.
            hidden = page is None or (folded and group.name == name)
            keep = HEADER_PREFIX + group.name if hidden else page.name
        self._fill(keep)
        self.post_message(self.Folded(self.folded))

    def action_fold(self) -> None:
        current = self._current()
        if current is not None and current[0].name:
            self.set_folded(current[0].name, True)

    def action_unfold(self) -> None:
        current = self._current()
        if current is not None and current[1] is None and current[0].name:
            self.set_folded(current[0].name, False)

    def show_page(self, name: str) -> None:
        """Highlight a page, unfolding its group first if it's folded away."""
        group = next((g for g in self._groups if any(p.name == name for p in g.pages)), None)
        if group is None:
            return
        if group.name in self._folded:
            self.set_folded(group.name, False)
        index = self._index_of(name)
        if index is not None:
            self.highlighted = index

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        # A heading isn't a page, so the page shown stays as it was.
        if event.option.id and event.option.id.startswith(HEADER_PREFIX):
            event.stop()

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        option_id = event.option.id or ""
        if option_id.startswith(HEADER_PREFIX):
            event.stop()
            name = option_id.removeprefix(HEADER_PREFIX)
            self.set_folded(name, name not in self._folded)
