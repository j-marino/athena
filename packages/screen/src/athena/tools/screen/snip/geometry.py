"""Selection geometry for the snip overlay. Free of Qt, so it can be tested without a display."""

import math
from typing import NamedTuple

HANDLE_RADIUS = 8


class Rect(NamedTuple):
    left: int
    top: int
    right: int
    bottom: int

    @property
    def width(self) -> int:
        return self.right - self.left

    @property
    def height(self) -> int:
        return self.bottom - self.top


def from_points(a: tuple[int, int], b: tuple[int, int]) -> Rect:
    return Rect(min(a[0], b[0]), min(a[1], b[1]), max(a[0], b[0]), max(a[1], b[1]))


def handle_positions(rect: Rect) -> dict[str, tuple[int, int]]:
    """Map each resize handle's name to its position. A name lists the edges it moves."""
    middle_x = (rect.left + rect.right) // 2
    middle_y = (rect.top + rect.bottom) // 2
    return {
        "top left": (rect.left, rect.top),
        "top": (middle_x, rect.top),
        "top right": (rect.right, rect.top),
        "right": (rect.right, middle_y),
        "bottom right": (rect.right, rect.bottom),
        "bottom": (middle_x, rect.bottom),
        "bottom left": (rect.left, rect.bottom),
        "left": (rect.left, middle_y),
    }


def handle_at(rect: Rect, point: tuple[int, int]) -> str | None:
    for name, (x, y) in handle_positions(rect).items():
        if abs(point[0] - x) <= HANDLE_RADIUS and abs(point[1] - y) <= HANDLE_RADIUS:
            return name
    return None


def resize(rect: Rect, handle: str, point: tuple[int, int]) -> Rect:
    """Move the handle's edges to the point. Dragging past the opposite edge flips the selection."""
    edges = handle.split()
    left = point[0] if "left" in edges else rect.left
    right = point[0] if "right" in edges else rect.right
    top = point[1] if "top" in edges else rect.top
    bottom = point[1] if "bottom" in edges else rect.bottom
    return from_points((left, top), (right, bottom))


def contains(rect: Rect, point: tuple[int, int]) -> bool:
    return rect.left <= point[0] <= rect.right and rect.top <= point[1] <= rect.bottom


def screen_source(screen: Rect, virtual: Rect, image_size: tuple[int, int]) -> Rect:
    """Return the part of the captured image that shows this screen."""
    return to_image_box(
        Rect(0, 0, screen.width, screen.height), screen, virtual, image_size
    ) or Rect(0, 0, *image_size)


def to_image_box(
    selection: Rect, screen: Rect, virtual: Rect, image_size: tuple[int, int]
) -> Rect | None:
    """Convert a selection in window coordinates to image pixels, or None if it's empty.

    Assumes the capture has one scale across the whole desktop. Rounds outward, so that a selection
    never cuts into something drawn right at its edge.
    """
    scale_x = image_size[0] / virtual.width
    scale_y = image_size[1] / virtual.height
    offset_x = screen.left - virtual.left
    offset_y = screen.top - virtual.top
    box = Rect(
        max(0, math.floor((selection.left + offset_x) * scale_x + 1e-9)),
        max(0, math.floor((selection.top + offset_y) * scale_y + 1e-9)),
        min(image_size[0], math.ceil((selection.right + offset_x) * scale_x - 1e-9)),
        min(image_size[1], math.ceil((selection.bottom + offset_y) * scale_y - 1e-9)),
    )
    return box if box.width > 0 and box.height > 0 else None
