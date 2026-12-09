"""The Games part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name="games",
    title="Games",
    summary="Learn git and more by fixing real problems with real commands, in a sandbox.",
    root=Path(__file__).resolve().parent,
    tools=("games",),
    provides={"practice": "athena.tools.games.practice"},
    help="""
athena games play git         learn git by fixing real problems, in a sandbox""",
)
