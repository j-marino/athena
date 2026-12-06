import json
import os
import subprocess
from types import SimpleNamespace

import pytest
from PIL import Image

from athena.tools.screen import snip
from athena.tools.screen.qr import decode_qr
from athena.tools.screen.snip import SnipError, select_region
from athena.tools.screen.snip.geometry import (
    Rect,
    from_points,
    handle_at,
    resize,
    screen_source,
    to_image_box,
)

SCREEN = Rect(0, 0, 1920, 1080)


def overlay_returns(monkeypatch, stdout="null", returncode=0, stderr=""):
    def run(command, **_kwargs):
        run.frozen_path = command[-1]
        run.was_private = os.stat(os.path.dirname(command[-1])).st_mode & 0o077 == 0
        return SimpleNamespace(stdout=stdout, returncode=returncode, stderr=stderr)

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(snip.importlib.util, "find_spec", lambda _name: object())
    return run


@pytest.mark.parametrize(
    ("scale", "image_size", "expected"),
    [
        (1, (1920, 1080), Rect(100, 200, 300, 400)),
        (1.25, (2400, 1350), Rect(125, 250, 375, 500)),
        (2, (3840, 2160), Rect(200, 400, 600, 800)),
    ],
)
def test_selection_maps_to_image_pixels_at_each_scale(scale, image_size, expected):
    assert to_image_box(Rect(100, 200, 300, 400), SCREEN, SCREEN, image_size) == expected


def test_fractional_mapping_rounds_outward():
    box = to_image_box(Rect(1, 1, 2, 2), SCREEN, SCREEN, (2400, 1350))
    assert box == Rect(1, 1, 3, 3)


def test_selection_on_second_monitor_includes_its_offset():
    second = Rect(1920, 0, 3840, 1080)
    virtual = Rect(0, 0, 3840, 1080)
    box = to_image_box(Rect(10, 20, 110, 120), second, virtual, (3840, 1080))
    assert box == Rect(1930, 20, 2030, 120)
    assert screen_source(second, virtual, (3840, 1080)) == second


def test_monitor_left_of_primary_has_negative_origin():
    left = Rect(-1920, 0, 0, 1080)
    virtual = Rect(-1920, 0, 1920, 1080)
    assert to_image_box(Rect(0, 0, 10, 10), left, virtual, (3840, 1080)) == Rect(0, 0, 10, 10)


def test_mapping_clamps_to_image_and_rejects_empty():
    assert to_image_box(Rect(1900, 1000, 2500, 2500), SCREEN, SCREEN, (1920, 1080)) == Rect(
        1900, 1000, 1920, 1080
    )
    assert to_image_box(Rect(50, 50, 50, 90), SCREEN, SCREEN, (1920, 1080)) is None


def test_points_normalize_in_any_drag_direction():
    assert from_points((30, 40), (10, 20)) == Rect(10, 20, 30, 40)


def test_handles_are_found_by_position():
    rect = Rect(100, 100, 200, 200)
    assert handle_at(rect, (102, 98)) == "top left"
    assert handle_at(rect, (150, 200)) == "bottom"
    assert handle_at(rect, (150, 150)) is None


@pytest.mark.parametrize(
    ("handle", "point", "expected"),
    [
        ("right", (300, 999), Rect(100, 100, 300, 200)),
        ("top left", (50, 60), Rect(50, 60, 200, 200)),
        ("left", (250, 0), Rect(200, 100, 250, 200)),
    ],
)
def test_resize_moves_only_the_handles_edges(handle, point, expected):
    assert resize(Rect(100, 100, 200, 200), handle, point) == expected


def test_select_region_crops_to_returned_box(monkeypatch):
    run = overlay_returns(monkeypatch, stdout=json.dumps([1, 2, 5, 8]))
    assert select_region(Image.new("RGB", (10, 10))).size == (4, 6)
    assert run.was_private


def test_select_region_cancel_returns_none_and_removes_frozen_image(monkeypatch):
    run = overlay_returns(monkeypatch, stdout="null\n")
    assert select_region(Image.new("RGB", (10, 10))) is None
    assert not os.path.exists(run.frozen_path)


def test_overlay_failure_reports_last_error_line(monkeypatch):
    overlay_returns(monkeypatch, returncode=1, stderr="noise\nno Qt platform plugin")
    with pytest.raises(SnipError, match="no Qt platform plugin"):
        select_region(Image.new("RGB", (10, 10)))


def test_invalid_overlay_output_is_an_error(monkeypatch):
    overlay_returns(monkeypatch, stdout="garbage")
    with pytest.raises(SnipError, match="invalid result"):
        select_region(Image.new("RGB", (10, 10)))


def test_missing_pyside_gives_install_hint(monkeypatch):
    monkeypatch.setattr(snip.importlib.util, "find_spec", lambda _name: None)
    with pytest.raises(SnipError, match=r"athena\[snip\]"):
        select_region(Image.new("RGB", (10, 10)))


@pytest.mark.parametrize("margin", [0, 2, 8])
def test_tightly_snipped_qr_code_still_decodes(qr_image, margin):
    # box_size 6 with border 4 means the code itself starts 24px in.
    code = qr_image("https://example.com/tight", box_size=6)
    inset = 24 - margin
    tight = code.crop((inset, inset, code.width - inset, code.height - inset))
    result = decode_qr(tight)
    assert result is not None and result.text == "https://example.com/tight"
