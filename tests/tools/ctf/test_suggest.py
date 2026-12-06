import pytest

from athena.core.suggestion import COPY
from athena.tools.ctf.suggest import ANALYZE, suggest


def titles(text):
    return [item.title for item in suggest(text)]


def test_existing_path_can_be_analysed(tmp_path):
    result = suggest(str(tmp_path))[0]
    assert result.action == ANALYZE
    assert result.payload == str(tmp_path)


@pytest.mark.parametrize("text", ["/does/not/exist/at/all", "hello", "tmp", "a/b/c\n/d"])
def test_other_text_is_not_a_path(text):
    assert "Analyse for CTF" not in titles(text)


def test_flag_can_be_copied():
    result = suggest("the flag is flag{hello_world} ok")[0]
    assert result.action == COPY
    assert result.payload == "flag{hello_world}"


@pytest.mark.parametrize(
    ("text", "title", "value"),
    [
        ("... --- ...", "Decode Morse code", "SOS"),
        (".... .. / - .... . .-. .", "Decode Morse code", "HI THERE"),
        ("01101000 01101001", "Decode binary", "hi"),
        ("0110100001101001", "Decode binary", "hi"),
        ("104 105 33 33", "Decode decimal character codes", "hi!!"),
    ],
)
def test_simple_encodings(text, title, value):
    result = next(item for item in suggest(text) if item.title == title)
    assert result.payload == value


@pytest.mark.parametrize("text", ["...", "---", "- - -x", "1 2 3 4", "999 999 999 999", "1010"])
def test_lookalikes_are_ignored(text):
    assert not any(t.startswith("Decode") for t in titles(text))


def test_blank_text_gives_nothing():
    assert suggest("   ") == []
