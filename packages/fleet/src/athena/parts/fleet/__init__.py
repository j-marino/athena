"""The Fleet part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name="fleet",
    title="Fleet",
    summary="Your own machines on your tailnet: which are up, and how each is doing.",
    root=Path(__file__).resolve().parent,
    tools=("fleet", "team"),
    provides={
        "fast_cli.team": "athena.tools.team.fast",
        "team_board": "athena.tools.team.remote",
        "team_ssh": "athena.tools.fleet.live",
    },
    help="""
athena fleet status           your machines on Tailscale, and what each last reported
athena team                   one task board for several people and their agents""",
)
