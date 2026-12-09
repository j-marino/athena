"""The CTF part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name="ctf",
    title="CTF",
    summary="Find flags and clues in challenge files, decode text, and test sites you may test.",
    root=Path(__file__).resolve().parent,
    tools=("ctf", "steg", "decode", "web", "wordlists"),
    commands=("writeup",),
    help="""
athena ctf analyze FOLDER     scan a challenge and get a short summary
athena ctf open FOLDER        the same, in the TUI with the assistant on
athena steg analyze FILE      hidden data in images, audio and video
athena decode auto TEXT       decode base64, hex and more, through every layer
athena web inspect URL        clues on a website you're allowed to test
athena wordlists get rockyou  download a wordlist
athena assist install         let the assistant suggest commands for your terminal
athena writeup PROGRESS.md    turn saved progress into a write-up""",
    provides={
        "assist": "athena.domains.ctf.assist",
        "commands": "athena.domains.ctf.commands",
        "learning_topics": "athena.domains.ctf.topics",
        "progress": "athena.domains.ctf.progress",
        "ranking": "athena.domains.ctf.next_steps",
        "recipe_text": "athena.domains.ctf.recipe_text",
        "writeup": "athena.domains.ctf.writeup",
    },
)
