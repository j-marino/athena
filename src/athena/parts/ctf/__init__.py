"""The CTF part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name='ctf',
    title='CTF',
    summary="Find flags and clues in challenge files, decode text and test websites you're allowed to.",
    root=Path(__file__).resolve().parent,
    tools=('ctf', 'steg', 'decode', 'web', 'wordlists'),
)
