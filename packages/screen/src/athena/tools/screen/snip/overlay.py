"""The snip overlay: freezes the screen and lets the user select a rectangle.

Run as a separate process, so Qt's event loop stays away from Textual's and PySide6 is only loaded
when it's needed. Takes an image path and prints the selection in image pixels as JSON, or `null`
if it was cancelled.
"""

import json
import sys

from PySide6.QtCore import QPoint, QRect, Qt
from PySide6.QtGui import QColor, QGuiApplication, QPainter, QPen, QPixmap
from PySide6.QtWidgets import QApplication, QWidget

from athena.tools.screen.snip.geometry import (
    HANDLE_RADIUS,
    Rect,
    contains,
    from_points,
    handle_at,
    handle_positions,
    resize,
    screen_source,
    to_image_box,
)

DIM = QColor(0, 0, 0, 120)
ACCENT = QColor(61, 174, 233)
LABEL_BACKGROUND = QColor(0, 0, 0, 190)
MIN_SELECTION = 3
HANDLE_CURSORS = {
    "top left": Qt.CursorShape.SizeFDiagCursor,
    "bottom right": Qt.CursorShape.SizeFDiagCursor,
    "top right": Qt.CursorShape.SizeBDiagCursor,
    "bottom left": Qt.CursorShape.SizeBDiagCursor,
    "top": Qt.CursorShape.SizeVerCursor,
    "bottom": Qt.CursorShape.SizeVerCursor,
    "left": Qt.CursorShape.SizeHorCursor,
    "right": Qt.CursorShape.SizeHorCursor,
}


def _rect(qrect: QRect) -> Rect:
    return Rect(
        qrect.left(), qrect.top(), qrect.left() + qrect.width(), qrect.top() + qrect.height()
    )


def _point(position: QPoint) -> tuple[int, int]:
    return position.x(), position.y()


class Session:
    """State shared by all the windows. A selection only ever lives on one screen."""

    def __init__(self, on_finish) -> None:
        self.windows: list[OverlayWindow] = []
        self.on_finish = on_finish
        self.finished = False

    def begin_selection_on(self, active: "OverlayWindow") -> None:
        for window in self.windows:
            if window is not active:
                window.clear_selection()

    def finish(self, box: Rect | None) -> None:
        # Only the first outcome counts: quitting closes the windows, which looks like a cancel.
        if not self.finished:
            self.finished = True
            self.on_finish(box)


class OverlayWindow(QWidget):
    def __init__(self, session: Session, pixmap: QPixmap, screen: Rect, virtual: Rect) -> None:
        super().__init__()
        self.session = session
        self.pixmap = pixmap
        self.screen_rect = screen
        self.virtual = virtual
        self.image_size = (pixmap.width(), pixmap.height())
        source = screen_source(screen, virtual, self.image_size)
        self.source = QRect(source.left, source.top, source.width, source.height)
        self.selection: Rect | None = None
        self._anchor: tuple[int, int] | None = None
        self._handle: str | None = None
        self._rect_at_press: Rect | None = None
        self.setWindowTitle("Athena snip")
        self.setMouseTracking(True)
        self.setCursor(Qt.CursorShape.CrossCursor)

    def clear_selection(self) -> None:
        self.selection = None
        self.update()

    def image_box(self) -> Rect | None:
        if self.selection is None:
            return None
        return to_image_box(self.selection, self.screen_rect, self.virtual, self.image_size)

    def confirm(self) -> None:
        box = self.image_box()
        if box is not None:
            self.session.finish(box)

    def mousePressEvent(self, event) -> None:
        if event.button() != Qt.MouseButton.LeftButton:
            return
        point = _point(event.position().toPoint())
        handle = handle_at(self.selection, point) if self.selection else None
        if handle:
            self._handle, self._rect_at_press = handle, self.selection
            return
        self.session.begin_selection_on(self)
        self._anchor = point
        self.selection = None
        self.update()

    def mouseMoveEvent(self, event) -> None:
        point = self._clamped(_point(event.position().toPoint()))
        if self._handle:
            self.selection = resize(self._rect_at_press, self._handle, point)
        elif self._anchor:
            self.selection = from_points(self._anchor, point)
        else:
            self._update_cursor(point)
            return
        self.update()

    def mouseReleaseEvent(self, event) -> None:
        if event.button() != Qt.MouseButton.LeftButton:
            return
        self._anchor = self._handle = self._rect_at_press = None
        selection = self.selection
        if selection and (selection.width < MIN_SELECTION or selection.height < MIN_SELECTION):
            self.selection = None
        self.update()

    def mouseDoubleClickEvent(self, event) -> None:
        point = _point(event.position().toPoint())
        if self.selection and contains(self.selection, point):
            self.confirm()

    def keyPressEvent(self, event) -> None:
        if event.key() == Qt.Key.Key_Escape:
            self.session.finish(None)
        elif event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            for window in self.session.windows:
                window.confirm()

    def closeEvent(self, event) -> None:
        self.session.finish(None)
        event.accept()

    def _clamped(self, point: tuple[int, int]) -> tuple[int, int]:
        return (
            max(0, min(point[0], self.width())),
            max(0, min(point[1], self.height())),
        )

    def _update_cursor(self, point: tuple[int, int]) -> None:
        handle = handle_at(self.selection, point) if self.selection else None
        self.setCursor(HANDLE_CURSORS[handle] if handle else Qt.CursorShape.CrossCursor)

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.drawPixmap(self.rect(), self.pixmap, self.source)
        painter.fillRect(self.rect(), DIM)
        if self.selection:
            self._paint_selection(painter, self.selection)

    def _paint_selection(self, painter: QPainter, selection: Rect) -> None:
        area = QRect(selection.left, selection.top, selection.width, selection.height)
        painter.save()
        painter.setClipRect(area)
        painter.drawPixmap(self.rect(), self.pixmap, self.source)
        painter.restore()
        painter.setPen(QPen(ACCENT, 1))
        painter.drawRect(area.adjusted(0, 0, -1, -1))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(ACCENT)
        size = HANDLE_RADIUS // 2
        for x, y in handle_positions(selection).values():
            painter.drawRect(x - size // 2, y - size // 2, size, size)
        self._paint_size_label(painter, selection)

    def _paint_size_label(self, painter: QPainter, selection: Rect) -> None:
        box = self.image_box()
        if box is None:
            return
        text = f"{box.width} × {box.height}"
        bounds = painter.fontMetrics().boundingRect(text).adjusted(-6, -3, 6, 3)
        y = selection.top - bounds.height() - 4
        if y < 0:
            y = selection.top + 4
        bounds.moveTo(selection.left, y)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(LABEL_BACKGROUND)
        painter.drawRect(bounds)
        painter.setPen(Qt.GlobalColor.white)
        painter.drawText(bounds, Qt.AlignmentFlag.AlignCenter, text)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m athena.tools.screen.snip.overlay IMAGE", file=sys.stderr)
        return 2
    app = QApplication(argv)
    pixmap = QPixmap(argv[1])
    if pixmap.isNull():
        print(f"Couldn't load {argv[1]}", file=sys.stderr)
        return 2

    result: list[Rect | None] = [None]

    def finish(box: Rect | None) -> None:
        result[0] = box
        app.quit()

    session = Session(finish)
    virtual = _rect(QGuiApplication.primaryScreen().virtualGeometry())
    for screen in QGuiApplication.screens():
        window = OverlayWindow(session, pixmap, _rect(screen.geometry()), virtual)
        session.windows.append(window)
        window.setGeometry(screen.geometry())
        window.create()
        window.windowHandle().setScreen(screen)
        window.showFullScreen()
    session.windows[0].activateWindow()
    app.exec()

    box = result[0]
    print(json.dumps(list(box) if box else None))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
