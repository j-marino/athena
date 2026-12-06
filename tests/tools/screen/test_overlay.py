"""Drives the real overlay widgets with simulated input on Qt's offscreen platform."""

import json
import os
import subprocess
import sys

import pytest
from PIL import Image

os.environ["QT_QPA_PLATFORM"] = "offscreen"
pytest.importorskip("PySide6")

from PySide6.QtCore import QPoint, Qt  # noqa: E402
from PySide6.QtGui import QPixmap  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from athena.tools.screen.snip.geometry import Rect  # noqa: E402
from athena.tools.screen.snip.overlay import OverlayWindow, Session  # noqa: E402

LEFT = Qt.MouseButton.LeftButton
SCREEN = Rect(0, 0, 800, 600)


@pytest.fixture
def overlay():
    app = QApplication.instance() or QApplication([])
    outcomes = []
    session = Session(outcomes.append)
    pixmap = QPixmap(1600, 1200)
    pixmap.fill(Qt.GlobalColor.white)
    window = OverlayWindow(session, pixmap, SCREEN, SCREEN)
    session.windows.append(window)
    window.resize(800, 600)
    window.show()
    yield window, outcomes, session, pixmap
    window.hide()
    app.processEvents()


def drag(window, start, end):
    QTest.mousePress(window, LEFT, pos=QPoint(*start))
    QTest.mouseMove(window, QPoint(*end))
    QTest.mouseRelease(window, LEFT, pos=QPoint(*end))


def test_drag_then_enter_returns_box_in_image_pixels(overlay):
    window, outcomes, *_ = overlay
    drag(window, (10, 20), (110, 220))
    QTest.keyClick(window, Qt.Key.Key_Return)
    assert outcomes == [Rect(20, 40, 220, 440)]


def test_backwards_drag_selects_the_same_area(overlay):
    window, outcomes, *_ = overlay
    drag(window, (110, 220), (10, 20))
    QTest.keyClick(window, Qt.Key.Key_Return)
    assert outcomes == [Rect(20, 40, 220, 440)]


def test_escape_cancels(overlay):
    window, outcomes, *_ = overlay
    drag(window, (10, 20), (110, 220))
    QTest.keyClick(window, Qt.Key.Key_Escape)
    assert outcomes == [None]


def test_enter_without_selection_does_nothing(overlay):
    window, outcomes, *_ = overlay
    QTest.keyClick(window, Qt.Key.Key_Return)
    assert outcomes == []


def test_click_without_drag_makes_no_selection(overlay):
    window, outcomes, *_ = overlay
    drag(window, (10, 20), (11, 21))
    assert window.selection is None


def test_handle_resizes_existing_selection(overlay):
    window, outcomes, *_ = overlay
    drag(window, (100, 100), (200, 200))
    drag(window, (200, 200), (300, 250))
    assert window.selection == Rect(100, 100, 300, 250)


def test_drag_elsewhere_starts_a_new_selection(overlay):
    window, *_ = overlay
    drag(window, (100, 100), (200, 200))
    drag(window, (400, 400), (450, 450))
    assert window.selection == Rect(400, 400, 450, 450)


def test_double_click_inside_selection_confirms(overlay):
    window, outcomes, *_ = overlay
    drag(window, (100, 100), (200, 200))
    QTest.mouseDClick(window, LEFT, pos=QPoint(150, 150))
    assert outcomes == [Rect(200, 200, 400, 400)]


def test_selection_is_cleared_on_other_screens(overlay):
    window, _, session, pixmap = overlay
    other = OverlayWindow(session, pixmap, SCREEN, SCREEN)
    session.windows.append(other)
    other.resize(800, 600)
    other.show()
    drag(window, (100, 100), (200, 200))
    drag(other, (10, 10), (60, 60))
    assert window.selection is None
    assert other.selection == Rect(10, 10, 60, 60)
    other.hide()


def test_painting_with_selection_does_not_crash(overlay):
    window, *_ = overlay
    drag(window, (100, 100), (200, 200))
    window.grab()


DRIVER = """
import sys
from PySide6.QtCore import QPoint, Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
from athena.tools.screen.snip import overlay

real_exec = QApplication.exec
LEFT = Qt.MouseButton.LeftButton

def drive():
    window = QApplication.topLevelWidgets()[0]
    QTest.mousePress(window, LEFT, pos=QPoint(10, 20))
    QTest.mouseMove(window, QPoint(110, 220))
    QTest.mouseRelease(window, LEFT, pos=QPoint(110, 220))
    QTest.keyClick(window, getattr(Qt.Key, sys.argv[2]))

def patched_exec(*args):
    QTimer.singleShot(50, drive)
    return real_exec()

overlay.QApplication.exec = patched_exec
sys.exit(overlay.main(["overlay", sys.argv[1]]))
"""


@pytest.mark.parametrize(
    ("key", "expected"),
    [("Key_Return", [10, 20, 110, 220]), ("Key_Escape", None)],
)
def test_process_prints_the_outcome(tmp_path, key, expected):
    """Runs the real entry point, including Qt closing its windows as the app quits."""
    frozen = tmp_path / "frozen.png"
    Image.new("RGB", (800, 800), "white").save(frozen)
    process = subprocess.run(
        [sys.executable, "-c", DRIVER, str(frozen), key],
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "QT_QPA_PLATFORM": "offscreen"},
    )
    assert process.returncode == 0, process.stderr
    assert json.loads(process.stdout) == expected
