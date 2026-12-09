"""The Linux part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name="linux",
    title="Linux",
    summary="See how your machine is doing, why, and how to improve and secure it.",
    root=Path(__file__).resolve().parent,
    tools=("system",),
    help="""
athena system boot            what took the time on your last boot""",
)
