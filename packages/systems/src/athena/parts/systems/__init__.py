"""The Systems part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name="systems",
    title="Systems",
    summary="Learn systems programming by writing real Rust, with pictures of what memory is doing.",
    root=Path(__file__).resolve().parent,
    tools=("systems",),
    help="""
athena systems play rust      learn Rust chapter by chapter, in a sandbox""",
)
