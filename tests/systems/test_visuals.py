"""Pictures fit in 80 columns, need no colour, and their arrows and bars point at real things."""

import pytest
from rich.cells import cell_len

from athena.tools.systems import levels, visuals

PICTURES = [
    pytest.param(visual, id=f"{level.id}:{index}")
    for level in levels.all_levels()
    for index, visual in enumerate(level.visuals)
    if visual.kind != "trace"
]


@pytest.mark.parametrize("visual", PICTURES)
def test_every_shipped_picture_is_valid(visual):
    assert visuals.problems(visual) == []


def test_most_levels_have_a_picture():
    group = levels.all_levels()
    assert sum(bool(level.visuals) for level in group) >= len(group) * 2 // 3


def test_the_required_kinds_of_picture_exist():
    kinds = {visual.kind for level in levels.all_levels() for visual in level.visuals}
    assert set(visuals.KINDS) == kinds


def memory(step):
    return visuals.Visual(title="T", kind="memory", steps=(step,))


def test_an_arrow_joins_a_stack_slot_to_a_heap_block():
    text = visuals.render(
        memory(
            {
                "stack": [{"name": "a", "value": "ptr", "to": "h"}],
                "heap": [{"id": "h", "text": "hello"}],
            }
        ),
        0,
    )
    assert "STACK" in text and "HEAP" in text and "hello" in text
    assert "▶" in text and "├" in text
    assert all(cell_len(line) <= visuals.WIDTH for line in text.split("\n"))


def test_an_arrow_to_nothing_is_reported():
    step = {"stack": [{"name": "a", "to": "gone"}]}
    assert "isn't there" in visuals.problems(memory(step))[0]


def test_something_too_wide_is_reported():
    step = {"stack": [{"name": "a", "value": "x" * 60}]}
    assert "doesn't fit" in visuals.problems(memory(step))[0]


def test_a_lifetime_bar_only_draws_up_to_the_current_line():
    visual = visuals.Visual(
        title="T",
        kind="lifetimes",
        source="one\ntwo\nthree",
        bars=({"name": "r", "kind": "shared", "from": 1, "to": 3},),
        steps=({"line": 1}, {"line": 3}),
    )
    assert "┴" not in visuals.render(visual, 0)
    assert "┴" in visuals.render(visual, 1)
    assert "Step 2 of 2" in visuals.render(visual, 9), "a step past the end shows the last"


def test_a_threads_table_grows_one_row_at_a_time():
    visual = visuals.Visual(
        title="T",
        kind="threads",
        lanes=("a", "b"),
        steps=({"at": "1", "cells": ["first", ""]}, {"at": "2", "cells": ["", "second"]}),
    )
    assert "second" not in visuals.render(visual, 0)
    assert "first" in visuals.render(visual, 1) and "second" in visuals.render(visual, 1)


def test_trace_output_is_treated_as_untrusted():
    output = (
        'noise\n{"note":"bad\\u001b[31m","stack":[{"name":"v","evil":"x"}],'
        '"heap":[{"id":"b","cells":["[red]x"]}]}\n{not json\n[1]\n'
    )
    steps = visuals.parse_trace(output)
    assert len(steps) == 1
    assert "\x1b" not in steps[0]["note"]
    assert "evil" not in steps[0]["stack"][0]
    assert steps[0]["heap"][0]["cells"] == ["[red]x"], "brackets stay plain text, and aren't markup"


def test_a_trace_cannot_print_without_limit():
    steps = visuals.parse_trace('{"note":"x"}\n' * (visuals.MAX_TRACE_STEPS + 50))
    assert len(steps) == visuals.MAX_TRACE_STEPS
