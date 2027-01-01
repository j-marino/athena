"""Keeps tools independent, so any tool can be added, changed or removed on its own."""

import ast
import pkgutil
import subprocess
import sys
from pathlib import Path

import pytest

import athena
import athena.tools
from athena.core.registry import discover

SRC = Path(athena.__file__).parent


def source_files(*folders):
    """Every Python file under a folder of the athena package, in core and in all the parts."""
    for root in athena.__path__:
        yield from Path(root, *folders).rglob("*.py")


TOOL_FOLDERS = [info.name for info in pkgutil.iter_modules(athena.tools.__path__) if info.ispkg]


def imported_modules(path):
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            yield node.module
            yield from (f"{node.module}.{alias.name}" for alias in node.names)


@pytest.mark.parametrize("folder", TOOL_FOLDERS)
def test_tools_do_not_import_each_other(folder):
    allowed = f"athena.tools.{folder}"
    for path in source_files("tools", folder):
        for module in imported_modules(path):
            if module.startswith("athena.tools."):
                assert module == allowed or module.startswith(f"{allowed}."), f"{path}: {module}"


def test_core_and_shell_do_not_import_specific_tools():
    forbidden = ("athena.tools.", "athena.domains.", "athena.parts.")
    for folder in ("core", "tui", "contract", "safety"):
        for path in (SRC / folder).rglob("*.py"):
            for module in imported_modules(path):
                assert not module.startswith(forbidden), f"{path}: {module}"
    for name in ("cli.py", "assist_cli.py", "manual.py", "fast_cli.py"):
        for module in imported_modules(SRC / name):
            assert not module.startswith(forbidden), module


def test_all_shipped_tools_load():
    assert discover().failures == {}


AI_LIBRARIES = (
    "openai",
    "anthropic",
    "ollama",
    "llama_cpp",
    "transformers",
    "langchain",
    "torch",
    "mcp",
    "chromadb",
    "lancedb",
    "faiss",
    "sentence_transformers",
    "onnxruntime",
)


def test_no_ai_libraries_anywhere():
    """Athena's answers come from written rules, so anyone can check how it got them."""
    for path in source_files():
        for module in imported_modules(path):
            assert module.split(".")[0] not in AI_LIBRARIES, f"{path}: {module}"


def test_no_shipped_python_file_is_gitignored():
    """Stock .gitignore rules like `parts/` and `lib/` must never hide a real Athena module."""
    repo = SRC.parent.parent
    if not (repo / ".git").exists():
        pytest.skip("Not a git checkout")
    files = [
        str(path.relative_to(repo))
        for base in (repo / "src", repo / "packages")
        if base.is_dir()
        for path in base.rglob("*.py")
    ]
    done = subprocess.run(
        ["git", "-C", str(repo), "check-ignore", "--stdin"],
        input="\n".join(files),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert done.stdout.strip() == "", f"Gitignored source files:\n{done.stdout}"


def test_the_contract_only_uses_the_standard_library():
    for path in source_files("contract"):
        for module in imported_modules(path):
            assert module.split(".")[0] in sys.stdlib_module_names, f"{path}: {module}"


def test_system_checks_cannot_reach_the_network_or_start_programs_themselves():
    """Everything they run goes through safety.probe, which has a fixed list of commands."""
    for path in source_files("domains", "system"):
        for module in imported_modules(path):
            name = module.split(".")[0]
            assert name not in ("subprocess", "socket", "httpx", "requests"), f"{path}: {module}"
            assert not module.startswith(("athena.tools", "athena.tui")), f"{path}: {module}"


NETWORK_MODULES = ("subprocess", "socket", "httpx", "requests", "urllib", "http", "ssl")


def test_recon_checks_cannot_reach_the_network_or_start_programs_themselves():
    """Recon only listens. What it runs goes through safety.probe, and it opens no sockets."""
    for path in source_files("domains", "recon"):
        for module in imported_modules(path):
            assert module.split(".")[0] not in NETWORK_MODULES, f"{path}: {module}"
            assert not module.startswith(("athena.tools", "athena.tui")), f"{path}: {module}"


def test_library_domain_cannot_reach_network_or_start_programs():
    """Signing and Git live in core, with fixed arguments. The library itself only reads files."""
    files = list(source_files("domains", "library"))
    assert files
    for path in files:
        for module in imported_modules(path):
            assert module.split(".")[0] not in NETWORK_MODULES, f"{path}: {module}"
            assert not module.startswith(("athena.tools", "athena.tui")), f"{path}: {module}"


def test_fleet_checks_cannot_reach_the_network_or_start_programs_themselves():
    """Git goes through core, and SSH and Taildrop live in tools/fleet. Judging only reads."""
    files = list(source_files("domains", "fleet"))
    assert files
    for path in files:
        for module in imported_modules(path):
            assert module.split(".")[0] not in NETWORK_MODULES, f"{path}: {module}"
            assert not module.startswith(("athena.tools", "athena.tui")), f"{path}: {module}"


NETWORK_IN_RECON = {
    # The public lookup: HTTPS to stat.ripe.net only, when a person asks.
    "public.py",
    # Network discovery, the only code that probes other devices. It needs raw sockets for pings,
    # port checks, mDNS, SSDP and NetBIOS, and httpx for UPnP descriptions, but only for ranges a
    # person added with `athena recon network scope add`, after they say yes that time. The
    # packets it builds and the answers it reads live in lan_wire.py, which has no sockets.
    "lan_scan.py",
}


def test_only_the_public_lookup_and_network_discovery_may_use_the_network_in_recon():
    """Recon's requests live in tools/recon/public.py and lan_scan.py, and nowhere else."""
    for path in source_files("tools", "recon"):
        if path.name in NETWORK_IN_RECON:
            continue
        for module in imported_modules(path):
            assert module.split(".")[0] not in NETWORK_MODULES, f"{path}: {module}"


def test_only_the_bluetooth_search_may_use_d_bus_in_recon():
    """The one time recon transmits is a Bluetooth search a person asked for, in bluetooth_scan.py.

    It talks to BlueZ over the system D-Bus with jeepney, holding one connection for the whole
    search, because BlueZ ends a search when the connection that started it closes. That's also
    why it isn't a probe: `busctl call` would close its connection, and stop the search, at once.
    It starts no processes either. What it reads goes through safety.probe, and the commands that
    change state (starting the service, unblocking the radio) are only shown for a person to run.
    """
    for path in [*source_files("tools", "recon"), *source_files("domains", "recon")]:
        modules = {module.split(".")[0] for module in imported_modules(path)}
        if path.parts[-3:] == ("tools", "recon", "bluetooth_scan.py"):
            assert "subprocess" not in modules and "socket" not in modules, path
            continue
        assert "jeepney" not in modules, f"{path} uses D-Bus directly"


def test_domains_do_not_import_each_other():
    domains = [
        entry
        for root in athena.__path__
        if Path(root, "domains").is_dir()
        for entry in Path(root, "domains").iterdir()
        if entry.is_dir()
    ]
    for domain in domains:
        if domain.name == "__pycache__":
            continue
        for path in domain.rglob("*.py"):
            for module in imported_modules(path):
                if module.startswith("athena.domains."):
                    assert module.split(".")[2] == domain.name, f"{path}: {module}"


def test_labs_do_not_weaken_the_recipe_sandbox(tmp_path):
    """A lab has a writable folder and a terminal. Recipes and file checks must not get those."""
    from athena.core import sandbox

    recipe = sandbox._bwrap_arguments(tmp_path)
    assert "--new-session" in recipe and "--bind" not in recipe
    lab = sandbox.lab_arguments(tmp_path, interactive=True)
    assert "--new-session" not in lab and "--bind" in lab
    assert "--new-session" in sandbox.lab_arguments(tmp_path)
    assert "--bind" not in sandbox.lab_arguments(tmp_path, read_only=True)
    assert "--unshare-all" in lab and str(tmp_path.home()) not in lab


WITHOUT_OTHER_PARTS = """
import sys

BLOCKED = (
    "athena.domains.ctf", "athena.parts.ctf", "athena.tools.ctf", "athena.tools.steg",
    "athena.tools.decode", "athena.tools.web", "athena.tools.wordlists", "athena.parts.osint",
    "athena.tools.osint", "athena.tools.indicators", "athena.parts.screen", "athena.tools.screen",
    "athena.parts.games", "athena.tools.games", "athena.parts.linux", "athena.tools.system",
    "athena.tools.overview", "athena.tools.packages", "athena.tools.tips", "athena.tools.cmd",
    "athena.tools.background",
    "athena.domains.system", "athena.domains.shell", "athena.parts.systems",
    "athena.tools.systems", "athena.parts.recon", "athena.tools.recon", "athena.domains.recon",
    "athena.parts.library", "athena.tools.lib", "athena.domains.library",
    "athena.parts.fleet", "athena.tools.fleet", "athena.domains.fleet",
)

class Block:
    def find_spec(self, name, path=None, target=None):
        if name.startswith(BLOCKED):
            raise ImportError(f"{name} isn't installed")

sys.meta_path.insert(0, Block())
"""
WITH_CORE_ONLY = r"""
import asyncio
from pathlib import Path
from rich.console import Console
from typer.testing import CliRunner
from athena.cli import build_app
from athena.core import cli_assist, learning, parts, ranking, recipes, recipe_scan, report
from athena.core.findings import Finding
from athena.core.registry import Discovery, discover
from athena.core.terminal import Command
from athena.tui.app import AthenaApp

assert parts.installed().parts == []
found = discover()
assert sorted(tool.name for tool in found.tools) == ["ask", "recipes"], found.tools
app = build_app(found)
runner = CliRunner()
result = runner.invoke(app, ["parts"])
assert result.exit_code == 0 and "[ ] ctf" in result.stdout, result.stdout
assert runner.invoke(app, ["explain"]).exit_code == 0
assert ranking.current().build([]) is None
assert learning.lessons() == {}
assert cli_assist.suggest(Command("1", 0, "/tmp", "strings a")) == []
text = "# athena: title = W\nstegseek {file} {wordlist:passwords}\n"
recipe = recipes.parse(text, Path("w.sh"), "x")
assert recipe.missing_wordlists() == ["passwords"]
assert recipe_scan.wordlist_tip(recipe).detail.endswith("athena install ctf")
console = Console(file=open("/dev/null", "w"))
report.print_findings(console, [Finding("a", "clue", "misc", "T", "D.")])

async def tui():
    async with AthenaApp(Discovery(tools=[])).run_test():
        pass

asyncio.run(tui())
for name in sys.modules:
    assert not name.startswith(BLOCKED), name
print("ok")
"""


RECON_ALONE = r"""
import json
from typer.testing import CliRunner
from athena.cli import build_app
from athena.core import parts
from athena.core.registry import discover

assert [part.name for part in parts.installed().parts] == ["recon"]
found = discover()
assert sorted(tool.name for tool in found.tools) == ["ask", "recipes", "recon"], found.failures
result = CliRunner().invoke(build_app(found), ["recon", "--json"])
assert result.exit_code == 0, result.output
assert json.loads(result.stdout)["command"]["tool"] == "recon"
print("ok")
"""


def test_recon_works_with_no_other_part_installed():
    blocked = WITHOUT_OTHER_PARTS.replace(
        '"athena.parts.recon", "athena.tools.recon", "athena.domains.recon",', ""
    )
    assert blocked != WITHOUT_OTHER_PARTS
    done = subprocess.run(
        [sys.executable, "-c", blocked + RECON_ALONE], capture_output=True, text=True, timeout=60
    )
    assert done.stdout.strip().endswith("ok"), done.stdout[-500:] + done.stderr[-1500:]


LIBRARY_ALONE = r"""
import json
from typer.testing import CliRunner
from athena.cli import build_app
from athena.core import parts
from athena.core.registry import discover

assert [part.name for part in parts.installed().parts] == ["library"]
found = discover()
assert sorted(tool.name for tool in found.tools) == ["ask", "lib", "recipes"], found.failures
result = CliRunner().invoke(build_app(found), ["lib", "status", "--json"])
assert result.exit_code == 0, result.output
assert json.loads(result.stdout)["command"]["tool"] == "lib"
print("ok")
"""


def test_library_works_with_no_other_part_installed():
    blocked = WITHOUT_OTHER_PARTS.replace(
        '"athena.parts.library", "athena.tools.lib", "athena.domains.library",', ""
    )
    assert blocked != WITHOUT_OTHER_PARTS
    done = subprocess.run(
        [sys.executable, "-c", blocked + LIBRARY_ALONE], capture_output=True, text=True, timeout=60
    )
    assert done.stdout.strip().endswith("ok"), done.stdout[-500:] + done.stderr[-1500:]


FLEET_ALONE = r"""
import json
from typer.testing import CliRunner
from athena.cli import build_app
from athena.core import parts
from athena.core.registry import discover

assert [part.name for part in parts.installed().parts] == ["fleet"]
found = discover()
assert sorted(tool.name for tool in found.tools) == ["ask", "fleet", "recipes"], found.failures
result = CliRunner().invoke(build_app(found), ["fleet", "status", "--json"])
assert result.exit_code == 0, result.output
assert json.loads(result.stdout)["command"]["tool"] == "fleet"
print("ok")
"""


def test_fleet_works_with_no_other_part_installed():
    blocked = WITHOUT_OTHER_PARTS.replace(
        '"athena.parts.fleet", "athena.tools.fleet", "athena.domains.fleet",', ""
    )
    assert blocked != WITHOUT_OTHER_PARTS
    done = subprocess.run(
        [sys.executable, "-c", blocked + FLEET_ALONE], capture_output=True, text=True, timeout=60
    )
    assert done.stdout.strip().endswith("ok"), done.stdout[-500:] + done.stderr[-1500:]


def test_core_works_with_no_parts_installed():
    """Parts only add to it. Core must start and work on its own, with all of them absent."""
    done = subprocess.run(
        [sys.executable, "-c", WITHOUT_OTHER_PARTS + WITH_CORE_ONLY],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.stdout.strip().endswith("ok"), done.stdout[-500:] + done.stderr[-1500:]
