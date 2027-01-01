"""The Fleet part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name="fleet",
    title="Fleet",
    summary="Your own machines on your tailnet: which are up, and how each is doing.",
    root=Path(__file__).resolve().parent,
    tools=("fleet",),
    help="""
athena fleet status           your machines on Tailscale, and what each last reported""",
)
