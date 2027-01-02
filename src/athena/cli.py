"""Command-line entry point. Each tool's commands sit under its own name."""

import json
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

import athena.contract as contract_module
from athena.contract import EXIT_FAILED, EXIT_MISSING_CAPABILITY, SCHEMA, data_envelope
from athena.core import parts, root_guard
from athena.core.agent_options import JsonOption, add_agent_format
from athena.core.registry import Discovery, discover
from athena.core.sanitize import sanitize

SCHEMA_FILE = Path(contract_module.__file__).parent / "report.schema.json"
ROOT_HELP = """\
Understand and improve your Linux machine, and learn as you go. Athena explains what it finds and
suggests what to try next. There's no AI in it, and it changes nothing by itself.

Start here:
athena                        open the TUI: arrow keys and Enter to choose a tool, q quits
athena explain                short lessons, like how a boot works
athena parts                  the parts of Athena, and what's installed"""
ROOT_EPILOG = """\
In the TUI: p sets the path, R scans subfolders, y copies, c copies a file's path,
o shows a lesson, w writes a write-up, h shows what recipes ran, T changes colours,
A opens the assistant. Every command has its own --help, like: athena ctf analyze --help"""


# Commands that live here rather than in a tool's folder.
_OWN_COMMANDS = (
    "agent",
    "assist",
    "collect",
    "debug-bundle",
    "doctor",
    "explain",
    "fix",
    "install",
    "manual",
    "parts",
    "remove",
    "schema",
    "update",
    "writeup",
)


def _lessons_data(topic: str | None, library: dict) -> dict:
    from athena.core import learning

    if topic is None:
        return {name: title for name, (title, _text) in sorted(library.items())}
    if topic not in library:
        return {"error": f"There's no lesson called {topic}."}
    title, text = library[topic]
    links = [{"title": item.title, "url": item.url} for item in learning.links_for(topic)]
    return {"topic": topic, "title": title, "text": text, "links": links}


def _root_help() -> str:
    """The help, from what's installed, naming other parts without pushing them."""
    lines = [part.help for part in parts.installed().parts if part.help]
    text = ROOT_HELP + "".join(f"\n{line}" for line in lines)
    absent = parts.absent()
    return text + (f"\n\nAlso available: {', '.join(absent)} (athena parts)" if absent else "")


def build_app(discovery: Discovery, only: str | None = None) -> typer.Typer:
    """The whole CLI, or with `only`, just that command, which loads far less.

    Tools have to load their CLI to add their commands, and that costs time on every run. The full
    manual and its help need them all, but `athena decode auto` only needs decode.
    """
    # athena --help is the full manual, like a man page. Each command keeps its own --help.
    root = typer.Typer(
        add_completion=False, help=_root_help(), epilog=ROOT_EPILOG, add_help_option=False
    )

    def show_manual(value: bool) -> None:
        if value:
            from athena import manual

            manual.show(root)
            raise typer.Exit()

    err_console = Console(stderr=True)

    @root.callback(invoke_without_command=True)
    def main(
        ctx: typer.Context,
        assist: Annotated[
            bool, typer.Option("--assist", help="Start the TUI with the clipboard assistant on.")
        ] = False,
        theme: Annotated[
            str | None,
            typer.Option("--theme", help="A colour scheme for this time, like nord. T changes it."),
        ] = None,
        _allow_root: Annotated[
            bool,
            typer.Option(
                root_guard.ALLOW_FLAG,
                help="Run as root anyway. Goes first. Reading files then needs the sandbox.",
            ),
        ] = False,
        _help: Annotated[
            bool,
            typer.Option(
                "--help",
                "-h",
                is_eager=True,
                callback=show_manual,
                help="Show the full manual: every command and option.",
            ),
        ] = False,
    ) -> None:
        for name, reason in failures.items():
            err_console.print(Text(f"Warning: couldn't load tool '{name}': {reason}", "yellow"))
        if ctx.invoked_subcommand is None:
            from athena.core.recipes import section_names
            from athena.tui.app import AthenaApp

            AthenaApp(
                discovery, assist=assist, welcome=True, sections=section_names(), theme=theme
            ).run()

    @root.command()
    def update(
        yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask first.")] = False,
    ) -> None:
        """Pull the latest Athena and reinstall it. Your recipes and wordlists are kept."""
        from athena.core import update as updater

        try:
            source = updater.find_source()
            changed = updater.local_changes(source)
            if changed:
                err_console.print(
                    Text(f"{source.folder} has changes of yours, so it wasn't updated:", "red")
                )
                for line in changed:
                    err_console.print(Text(f"  {line}"))
                raise typer.Exit(1)
            for recipe in updater.misplaced_recipes(source):
                err_console.print(
                    Text(
                        f"Note: {recipe} is inside Athena's folder. Move it to your own recipes "
                        "folder (athena recipes where) so it's safe.",
                        "yellow",
                    )
                )
            print(f"This pulls {source.folder} and reinstalls it with uv.")
            if not yes and not typer.confirm("Update now?"):
                raise typer.Exit(0)
            print(updater.pull(source).strip())
            updater.reinstall(source)
        except updater.UpdateError as exc:
            err_console.print(Text(f"Error: {exc}", "red"))
            raise typer.Exit(1) from exc
        print("Updated. Your recipes, wordlists, history and progress were left as they are.")

    if only in (None, "assist"):
        from athena import assist_cli

        root.add_typer(
            assist_cli.build(discovery),
            name="assist",
            help="Suggest commands for what you run in your other terminals.",
        )

    if only in (None, "agent"):
        from athena.core import agent_typer

        root.add_typer(
            agent_typer.build(), name="agent", help="Short setup notes and figures for AI agents."
        )

    if only in (None, "fix"):
        from athena.core import fix_cli

        root.command("fix", epilog=fix_cli.EXAMPLES)(fix_cli.fix)

    @root.command()
    def explain(
        topic: Annotated[
            str | None, typer.Argument(help="A topic, like rsa. Leave out to list.")
        ] = None,
        as_json: JsonOption = False,
    ) -> None:
        """A short lesson on a CTF technique, like magic bytes, RSA or steghide. Works offline."""
        from athena.core import learning

        library = learning.lessons()
        if as_json:
            print(
                json.dumps(data_envelope("explain", topic or "list", _lessons_data(topic, library)))
            )
            return
        if topic is None or topic not in library:
            if topic is not None:
                err_console.print(Text(f"There's no lesson called {topic!r}.", "yellow"))
            for name, (title, _text) in sorted(library.items()):
                print(f"{name:24} {title}")
            return
        title, text = library[topic]
        print(title + "\n")
        print(text)
        links = learning.links_for(topic)
        if links:
            print("\nTo learn more:")
            for item in links:
                print(f"  {item.title} ({item.site}): {item.url}")

    for provider in parts.providers("commands"):
        provider.add(root, err_console)

    @root.command()
    def doctor(
        as_json: JsonOption = False,
    ) -> None:
        """Check that Athena itself is working: its parts, sandbox and shell hook."""
        import platform

        from athena import __version__
        from athena.core import sandbox, terminal

        found = parts.installed()
        data = {
            "version": __version__,
            "python": platform.python_version(),
            "parts": [part.name for part in found.parts],
            "part_failures": found.failures,
            "tool_failures": discovery.failures,
            "sandbox": sandbox.available(),
            "sandbox_problem": sandbox.problem(),
            "shell_hook": terminal.installed_shells(),
        }
        if as_json:
            print(json.dumps(data_envelope("doctor", "check", data), indent=2, sort_keys=True))
            return
        print(f"Athena {__version__}, on Python {data['python']}")
        print(f"Parts: {', '.join(data['parts']) or 'none. See: athena parts'}")
        print(
            "Sandbox: "
            + (
                "working"
                if data["sandbox"]
                else f"not working, so recipes can't run. {data['sandbox_problem']}"
            )
        )
        print(f"Shell hook: {', '.join(data['shell_hook']) or 'not installed'}")
        for name, reason in {**found.failures, **discovery.failures}.items():
            err_console.print(Text(f"Problem with {name}: {reason}", "yellow"))

    @root.command("manual")
    def full_manual() -> None:
        """The full manual: every command, option and key. It's long, so agents use agent find."""
        from athena import manual

        manual.show(root)

    @root.command("schema")
    def schema() -> None:
        """Print the JSON Schema of Athena's reports, for scripts and AI readers."""
        print(SCHEMA_FILE.read_text(encoding="utf-8"), end="")

    @root.command("install")
    def install_parts(
        names: Annotated[list[str], typer.Argument(metavar="PART...", help="Like games or ctf.")],
        yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask first.")] = False,
    ) -> None:
        """Add parts of Athena. What you have stays. It shows the command, and asks first."""
        _change_parts(names, yes, adding=True)

    @root.command("remove")
    def remove_parts(
        names: Annotated[list[str], typer.Argument(metavar="PART...", help="Like games or ctf.")],
        yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask first.")] = False,
    ) -> None:
        """Remove parts of Athena. Your own files stay. It shows the command, and asks first."""
        _change_parts(names, yes, adding=False)

    def _change_parts(names: list[str], yes: bool, adding: bool) -> None:
        from athena.core import update as updater

        known = parts.catalogue()
        unknown = [name for name in names if name not in known]
        if unknown:
            err_console.print(
                Text(f"There's no part called {sanitize(unknown[0])}. See: athena parts", "red")
            )
            raise typer.Exit(1)
        try:
            source = updater.find_source()
            changed = (
                updater.with_parts(source, names)
                if adding
                else updater.without_parts(source, names, sorted(known))
            )
            print("This runs: " + " ".join(updater.command_for(changed)))
            if not adding:
                print(
                    "Your own files stay, in ~/.config/athena and ~/.local/share/athena, in case "
                    "you add it back. Delete them yourself if you don't want them."
                )
            if not yes and not typer.confirm("Go ahead?"):
                raise typer.Exit(0)
            updater.reinstall(changed)
        except updater.UpdateError as exc:
            err_console.print(Text(f"Error: {exc}", "red"))
            hint = "uv sync --extra " + names[0] if adding else "uv sync"
            err_console.print(Text(f"From a checkout, use: {hint}", "yellow"))
            raise typer.Exit(1) from exc
        print("Done.")

    @root.command("parts")
    def list_parts(
        as_json: JsonOption = False,
    ) -> None:
        """List the parts of Athena: what's installed, and what else there is."""
        found = parts.installed()
        rows = [
            {
                "name": name,
                "title": entry["title"],
                "summary": entry["summary"],
                "installed": found.get(name) is not None,
            }
            for name, entry in parts.catalogue().items()
        ]
        known = set(parts.catalogue())
        rows += [
            {
                "name": p.name,
                "title": p.title,
                "summary": p.summary,
                "installed": True,
                "own": False,
            }
            for p in found.parts
            if p.name not in known
        ]
        if as_json:
            print(json.dumps({"parts": rows, "failures": found.failures}, indent=2, sort_keys=True))
            return
        for row in rows:
            mark = "x" if row["installed"] else " "
            note = "  (not from Athena)" if row.get("own") is False else ""
            print(f"[{mark}] {row['name']:8} {row['summary']}{note}")
        for name, reason in found.failures.items():
            err_console.print(Text(f"Couldn't load part '{name}': {reason}", "yellow"))

    failures = dict(discovery.failures)
    for tool in discovery.tools:
        if tool.cli is None or only not in (None, tool.name):
            continue
        try:
            root.add_typer(tool.cli(), name=tool.name, help=tool.description)
        # A tool's CLI can fail in any way, and that shouldn't stop the other tools.
        except Exception as exc:
            failures[tool.name] = f"{type(exc).__name__}: {exc}"
    add_agent_format(root)
    return root


def _wanted(arguments: list[str], discovery: Discovery) -> str | None:
    """Which single command these arguments ask for, or None if everything has to load."""
    if not arguments:
        return ""  # The TUI, which doesn't use any tool's command-line part.
    first = arguments[0]
    if first == "manual":
        return None  # It lists every command.
    known = {tool.name for tool in discovery.tools}.union(_OWN_COMMANDS)
    return first if first in known else None


def _refuse(problem: str, arguments: list[str]) -> None:
    """Say why it stopped. With --json, a script still gets JSON."""
    if "--json" in arguments:
        print(json.dumps({"schema": SCHEMA, "status": "error", "errors": [problem]}))
    else:
        Console(stderr=True).print(Text(problem, style="red"))
    raise SystemExit(EXIT_FAILED)


def _not_installed(part: str, arguments: list[str]) -> None:
    message = parts.not_installed_message(part)
    if "--json" in arguments:
        print(json.dumps({"schema": SCHEMA, "status": "error", "errors": [message]}))
    else:
        Console(stderr=True).print(Text(message, style="yellow"))
    raise SystemExit(EXIT_MISSING_CAPABILITY)


class _App:
    """The `athena` command. It only builds what this run needs, when it's run."""

    def __call__(self, *args, **kwargs):
        arguments = sys.argv[1:]
        problem = root_guard.refusal(arguments)
        if problem:
            _refuse(problem, arguments)
        if arguments[:1] == [root_guard.ALLOW_FLAG]:
            arguments = arguments[1:]
        discovery = discover()
        if arguments and arguments[0] not in {tool.name for tool in discovery.tools}:
            missing = parts.missing_part_for(arguments[0])
            if missing:
                _not_installed(missing, arguments)
        return build_app(discovery, _wanted(arguments, discovery))(*args, **kwargs)


app = _App()
