"""The Linux part."""

from pathlib import Path

from athena.core.parts import Part

PART = Part(
    name="linux",
    title="Linux",
    summary="See how your machine is doing, why, and how to improve and secure it.",
    root=Path(__file__).resolve().parent,
    tools=("system", "overview", "packages", "tips", "cmd", "background"),
    commands=("collect", "debug-bundle"),
    provides={
        "answers": "athena.domains.system.overview.answers",
        "assist": "athena.domains.shell.assist",
        "command_help": "athena.domains.shell.command_help",
        "commands": "athena.domains.system.commands",
        "fixes": "athena.domains.system.fixes",
        "overview_judge": "athena.domains.system.overview.rules",
        "overview_remote": "athena.domains.system.overview.remote",
    },
    help="""
athena overview               your machine on one screen: who can get in, what to improve
athena fix                    apply a fix it suggested, once you agree, and check it worked
athena packages               updates, leftovers and broken packages
athena tips                   where your commands could be shorter. Off unless you turn it on
athena cmd explain "tar -xzf x"  what a command does, without running it
athena system bottlenecks     what is holding your machine back right now
athena background on          warn about changes and keep boot history. Off unless you turn it on
athena system boot            what took the time on your last boot""",
)
