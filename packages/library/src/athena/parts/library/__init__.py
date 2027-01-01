"""The Library part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name="library",
    title="Library",
    summary="Dual personal and project agent memory, conflict-free and verified locally.",
    root=Path(__file__).resolve().parent,
    tools=("lib",),
    provides={
        "fast_cli": "athena.tools.lib.fast",
        "inbox": "athena.tools.lib.ops",
        "dead_end_hints": "athena.domains.library.hints",
    },
    help="""
athena lib                    notes your agents keep: what worked, and what didn't""",
)
