"""The Recon part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name="recon",
    title="Recon",
    summary="What's plugged in, what this machine talks to, and what's around you. Only listens.",
    root=Path(__file__).resolve().parent,
    tools=("recon",),
    help="""
athena recon                  what's plugged in, what you talk to, and what's around you""",
)
