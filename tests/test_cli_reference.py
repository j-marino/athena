"""The README's command reference must match the CLI. Regenerate it after changing commands."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "cli_reference", ROOT / "scripts" / "cli_reference.py"
)
cli_reference = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli_reference)


def test_the_readme_lists_every_command_and_option_as_they_are():
    current = (ROOT / "README.md").read_text(encoding="utf-8")
    assert cli_reference.updated(current) == current, (
        "README.md's command reference is out of date. Run: uv run python scripts/cli_reference.py"
    )


def test_every_command_is_in_the_reference():
    text = cli_reference.reference()
    for command in ("athena ctf analyze", "athena web scope add", "athena osint person link"):
        assert f"#### `{command}`" in text
    assert "`--flag-prefix TEXT`" in text and "(default: `10.0`)" in text
