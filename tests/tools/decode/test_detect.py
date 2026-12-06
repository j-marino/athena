import base64
import json

import pytest

from athena.core.suggestion import COPY
from athena.tools.decode.detect import suggest


def titles(text):
    return [item.title for item in suggest(text)]


def b64(text):
    return base64.b64encode(text.encode()).decode()


def jwt(header, payload, signature="sig"):
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    return f"{part(header)}.{part(payload)}.{signature}"


def test_base64_is_decoded_and_offered_for_copying():
    result = suggest(b64("flag{hello_athena_ctf}"))[0]
    assert result.title == "Decode base64"
    assert result.action == COPY
    assert result.payload == "flag{hello_athena_ctf}"
    assert "flag{hello_athena_ctf}" in result.preview


def test_url_safe_and_unpadded_base64_work():
    encoded = base64.urlsafe_b64encode(b"subjects?with+symbols>>>").decode().rstrip("=")
    assert "Decode base64" in titles(encoded)


@pytest.mark.parametrize(
    "text",
    [
        "hello",
        "internationalization",
        "abcdefghijklmnopqrstuvwxyz",
        "just some ordinary words here",
        "",
        "   ",
        base64.b64encode(bytes(range(32))).decode(),
    ],
)
def test_ordinary_text_and_binary_data_are_not_called_base64(text):
    assert "Decode base64" not in titles(text)


def test_hex_is_decoded():
    assert suggest("0x" + b"flag{hex}".hex())[0].payload == "flag{hex}"
    assert suggest(b"flag{hex}".hex())[0].payload == "flag{hex}"


@pytest.mark.parametrize("text", ["abc", "deadbee", "12345678"])
def test_short_or_unreadable_hex_is_not_decoded(text):
    assert "Decode hex" not in titles(text)


def test_url_encoding_is_decoded_even_with_spaces():
    assert suggest("a%20b c%2Fd")[0].payload == "a b c/d"


def test_jwt_shows_both_parts_and_warns_about_the_signature():
    result = suggest(jwt({"alg": "HS256"}, {"sub": "jane"}))[0]
    assert result.title == "Decode JWT"
    assert json.loads(result.payload)["payload"] == {"sub": "jane"}
    assert "signature wasn't checked" in result.preview


def test_jwt_lookalike_is_ignored():
    assert "Decode JWT" not in titles("eyJabc.def.ghi")
    assert "Decode JWT" not in titles(jwt({"no_alg": 1}, {"a": 1}))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a" * 32, "Could be MD5 or NTLM"),
        ("b" * 40, "Could be SHA-1"),
        ("c" * 64, "Could be SHA-256"),
        ("d" * 128, "Could be SHA-512"),
        ("$2b$12$abcdefghijklmnopqrstuv", "Could be a bcrypt hash"),
        ("$6$salt$hash", "Could be a sha512crypt hash"),
    ],
)
def test_hashes_are_only_ever_a_possibility(text, expected):
    result = next(item for item in suggest(text) if item.title == expected)
    assert result.action is None


def test_uneven_hash_length_is_not_a_hash():
    assert not any("Could be" in title for title in titles("a" * 33))


def test_decoded_escape_sequences_are_kept_out_of_readable_results():
    assert suggest(b64("safe\x1b[2Jtext-long-enough")) == []
