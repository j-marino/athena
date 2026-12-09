"""The OSINT part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name="osint",
    title="OSINT",
    summary="Check where a username exists, keep profiles, and clean up links and addresses.",
    root=Path(__file__).resolve().parent,
    tools=("osint", "indicators"),
)
