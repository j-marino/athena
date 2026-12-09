"""A new language is a folder of data. This adds C with no code, and proves a level in it."""

import shutil
from pathlib import Path

import pytest

from athena.core import sandbox
from athena.tools.systems import checking, levels, verify

SUBJECT = """
title = "C"
order = 20
about = "A small proof."

[toolchain]
programs = ["cc", "make"]

[install]
Fedora = "sudo dnf install gcc make"

[steps.build]
run = ["make", "build"]
timeout = 30

[steps.test]
run = ["make", "test"]
timeout = 30

[[template]]
path = "Makefile"
text = '''
build:
\tcc -Wall -Werror -o add_test tests/add_test.c src/add.c
test: build
\t./add_test
'''

[[chapters]]
id = "basics"
title = "Basics"
"""

LEVEL = """
format = 1
id = "c/add"
title = "Add two numbers"
chapter = "basics"
goal = "Make add work."
book = "https://example.org/"
open = "src/add.c"
hints = { steps = ["One.", "Two.", "Three."] }

[[start]]
path = "src/add.c"
text = "int add(int a, int b) { return a - b; }"

[[hidden]]
path = "tests/add_test.c"
text = '''
int add(int a, int b);
int main(void) { return add(2, 3) == 5 ? 0 : 1; }
'''

[[checks]]
type = "tests"

[[solutions]]
why = "Add them."
[[solutions.files]]
path = "src/add.c"
text = "int add(int a, int b) { return a + b; }"

[[not_solutions]]
why = "This doesn't compile."
expect_says = "doesn't build"
[[not_solutions.files]]
path = "src/add.c"
text = "int add(int a, int b) { return nope; }"

[explain]
what_changed = "It adds."
bites = "Signed overflow is undefined."
"""


@pytest.fixture
def with_c(tmp_path, monkeypatch):
    root = tmp_path / "levels"
    (root / "c" / "basics").mkdir(parents=True)
    (root / "c" / "subject.toml").write_text(SUBJECT)
    (root / "c" / "basics" / "add.toml").write_text(LEVEL)
    monkeypatch.setattr(levels, "LEVELS_DIR", root)
    return tmp_path / "scratch"


def test_a_language_is_found_from_data_alone(with_c):
    assert [subject.name for subject in levels.subjects()] == ["c"]
    level = levels.get("c/add")
    assert level.goal == "Make add work."
    assert verify.data_problems(level, levels.subject_of(level)) == []


@pytest.mark.skipif(
    not (sandbox.available() and shutil.which("cc") and shutil.which("make")),
    reason="needs bubblewrap, cc and make",
)
def test_a_c_level_is_proved_by_the_same_code_as_a_rust_one(with_c):
    level = levels.get("c/add")
    Path(with_c).mkdir()
    assert verify.problems(level, with_c) == []


def test_a_missing_compiler_says_how_to_get_it(with_c, monkeypatch):
    from athena.tools.systems import toolchain

    monkeypatch.setattr(toolchain, "missing_for", lambda *_: ["cc"])
    monkeypatch.setattr(sandbox, "available", lambda: True)
    level = levels.get("c/add")
    why = checking.why_not(level, levels.subject_of(level))
    assert "sudo dnf install gcc make" in why and "doesn't install anything" in why
