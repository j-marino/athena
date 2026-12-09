"""The fast flag search must find exactly what the original patterns found, in the same order."""

import random
import re

import pytest

from athena.domains.ctf import flags

BODY = r"\{[^\s{}%\x00-\x1f\x7f-\xff]{2,120}\}"
OLD_KNOWN = re.compile(("(?i)(?:" + "|".join(flags.KNOWN_PREFIXES) + ")" + BODY).encode())
OLD_GENERIC = re.compile(("[A-Z][A-Z0-9_]{1,15}" + BODY).encode())
PIECES = [
    *(name.encode() for name in flags.KNOWN_PREFIXES),
    b"picoCTF",
    b"FLAG",
    b"fLaG",
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    b"A",
    b"AB",
    b"1AB",
    b"_AB_",
    b"a_B1",
    b"9_",
    b"{",
    b"}",
    b"{}",
    b"{a}",
    b"{ab}",
    b"{abc}",
    b"{" + b"x" * 120 + b"}",
    b"{" + b"x" * 121 + b"}",
    b"{a b}",
    b"{a%b}",
    b"{a{b}",
    b"{a\x00b}",
    b"{a\xffb}",
    b" ",
    b"\n",
    b"xx",
    b"\xff",
    b"\x00",
    b"ctfctf",
    b"xflag",
]


@pytest.mark.parametrize("seed", range(40))
def test_it_finds_exactly_the_same_flags_as_the_patterns(seed):
    source = random.Random(seed)
    data = b"".join(source.choice(PIECES) for _ in range(4000))
    assert flags._known_flags(data) == OLD_KNOWN.findall(data)
    assert flags._generic_flags(data) == OLD_GENERIC.findall(data)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"{ab}",
        b"flag{ab}",
        b"picoctf{ab}",
        b"PICOCTF{ab}",
        b"actf{ab}ctf{cd}",
        b"AB{cd}EF{gh}",
        b"A{cd}",
        b"ABCDEFGHIJKLMNOPQRST{cd}",
        b"1234567890123456AB{cd}",
        b"ab_CD{ef}",
    ],
)
def test_edge_cases_match(data):
    assert flags._known_flags(data) == OLD_KNOWN.findall(data)
    assert flags._generic_flags(data) == OLD_GENERIC.findall(data)
