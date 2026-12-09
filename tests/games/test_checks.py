import pytest

from athena.tools.games import checks, levels


@pytest.mark.parametrize(
    "bad",
    [
        {"type": "nope"},
        {"type": "shell", "command": "rm -rf ~"},
        {"type": "git.clean"},
        {"type": "git.clean", "repo": "../../etc"},
        {"type": "git.clean", "repo": "/etc"},
        {"type": "git.clean", "repo": "--upload-pack=x"},
        {"type": "git.file_at", "repo": "a", "ref": "--output=/x", "path": "b"},
        {"type": "git.file_at", "repo": "a", "ref": "$(id)", "path": "b"},
        {"type": "file.exists", "path": "../secret"},
        {"type": "not", "check": {"type": "nope"}},
        {"type": "any", "checks": [{"type": "git.clean", "repo": "/etc"}]},
    ],
)
def test_a_bad_check_is_refused(bad):
    with pytest.raises(checks.CheckError):
        checks.validate(bad)


LEVEL = """
format = 1
id = "git/x"
title = "T"
goal = "G"
{extra}
[[checks]]
type = "file.exists"
path = "a"
"""


@pytest.mark.parametrize(
    "extra",
    [
        '[setup]\ncwd = "../.."',
        '[[setup.files]]\npath = "/etc/passwd"\ntext = "x"',
        '[[setup.files]]\npath = "../../.bashrc"\ntext = "x"',
        '[[feedback]]\nsays = "x"\nwhen = { type = "nope" }',
        '[[solutions]]\nwhy = "x"\nrun = "not a list"',
    ],
)
def test_a_level_cannot_reach_outside_its_folder_or_use_unknown_checks(extra):
    with pytest.raises(levels.LevelError):
        levels.parse(LEVEL.format(extra=extra))


def test_escape_sequences_in_level_text_are_refused():
    with pytest.raises(levels.LevelError):
        levels.parse(LEVEL.format(extra="").replace('"G"', '"G\\u001b[31m"'))


@pytest.mark.parametrize("bad", ['id = "../x"', 'id = "git"', 'id = "Git/$(id)"'])
def test_bad_ids_are_refused(bad):
    with pytest.raises(levels.LevelError):
        levels.parse(LEVEL.format(extra="").replace('id = "git/x"', bad))
