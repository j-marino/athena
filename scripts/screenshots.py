"""Make the README's pictures from made-up data, so nothing about a real machine is in them.

Run it with: uv run python scripts/screenshots.py [FOLDER]
It saves an SVG of each page, by default in docs/images/. Your own notes, settings and logs are
never read: everything lives in a temporary folder that's deleted afterwards.
"""

import asyncio
import json
import os
import re
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path

SIZE = (120, 34)
PAGES = ("lib", "agents", "tokens")
NOTES = (
    ("attempt", "Reloading the Wi-Fi driver over SSH hangs", {"outcome": "dead_end"}, 40, ()),
    ("finding", "The journal fills the disk in a week", {}, 33, ()),
    ("decision", "Keep 500 MB of logs", {}, 30, (1,)),
    ("attempt", "Masking the update timer breaks upgrades", {"outcome": "dead_end"}, 21, ()),
    ("playbook", "Restore a service after a failed upgrade", {}, 15, (3,)),
    ("finding", "The test suite needs bubblewrap", {}, 9, ()),
    ("attempt", "Restarting NetworkManager fixes Wi-Fi", {"outcome": "worked"}, 4, (0,)),
    ("finding", "Backups skip files over 4 GB", {}, 2, ()),
)
RUNS = (
    ("overview all", 46000, 3700, 0),
    ("lib preflight", 2100, 410, 1),
    ("system journal", 88000, 3900, 0),
    ("recon connections", 21000, 2600, 0),
    ("packages check", 9000, 1200, 0),
    ("lib search", 5200, 900, 0),
)


def fill() -> None:
    """Write the made-up notes, tasks and log lines."""
    from athena.core import agent_output, board, settings
    from athena.domains.library import format as fmt
    from athena.tools.lib import ops

    now, ids = fmt.now(), []
    for kind, title, extra, weeks, links in NOTES:
        fmt.now = lambda days=weeks: now - timedelta(days=days)
        words = {"summary": "An example note.", "avoid": "Don't do this over SSH."}
        made = ops.record(
            kind, title, related=[ids[i] for i in links], force=True, **words, **extra
        )
        ids.append(made["id"])
        if len(ids) not in (4, 8):
            ops.verify(made["id"])
    fmt.now = lambda: now

    tasks = board.Board()
    for title, after in (
        ("Read the config parser and list its bugs", ()),
        ("Fix the tab handling", ("t1",)),
        ("Add tests for empty files", ("t1",)),
        ("Update the manual page", ("t2",)),
        ("Try the release build on Debian", ()),
        ("Publish the release", ("t3", "t4", "t5")),
    ):
        tasks.add(title, "", after, "person")
    tasks.change("claim", "t1", who="claude")
    tasks.change("done", "t1", "Tabs are read as one space. See parser.py, line 88.", "claude")
    tasks.change("claim", "t2", who="codex")
    tasks.change("claim", "t5", who="gemini")
    tasks.change("block", "t5", "The build needs libfoo 2, and Debian has 1.9.", "gemini")

    lines = []
    for back in reversed(range(14)):
        for index, (name, raw, sent, hits) in enumerate(RUNS * (1 + back * 5 % 3)):
            if (index + back) % 3:
                agent = ("claude", "codex", "claude", "gemini")[(index * 3 + back) % 4]
                event = {"ts": int(time.time()) - back * 86400, "subcommand": name}
                event |= {"agent": agent, "raw_bytes": raw, "emitted_bytes": sent}
                lines.append(json.dumps({**event, "dead_end_hits": hits}))
    log = settings.state_dir() / agent_output.LOG_NAME
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("\n".join(lines) + "\n")


async def draw(folder: Path) -> None:
    from athena.tui.app import AthenaApp
    from athena.tui.sidebar import Sidebar

    app = AthenaApp()
    async with app.run_test(size=SIZE) as pilot:
        for name in PAGES:
            app.query_one("#tools", Sidebar).show_page(name)
            await pilot.pause(0.5)
            app.query_one(f"#tool-{name}").focus()
            await pilot.pause(1)
            await pilot.press(*{"lib": ("m", "down", "down"), "agents": ("down",)}.get(name, ()))
            await pilot.pause(0.5)
            svg = app.export_screenshot(title="Athena")
            # The page would otherwise fetch its font from the network when opened.
            svg = re.sub(r"@font-face \{.*?\}\s*", "", svg, flags=re.DOTALL)
            (folder / f"{name}.svg").write_text(svg, encoding="utf-8")


def main() -> None:
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/images").resolve()
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        for name in ("CONFIG", "STATE", "DATA", "CACHE"):
            os.environ[f"XDG_{name}_HOME"] = f"{temp}/{name.lower()}"
        project = Path(temp) / "parser"
        (project / ".git").mkdir(parents=True)
        os.chdir(project)
        fill()
        asyncio.run(draw(folder))
    print(f"Saved {len(PAGES)} pictures in {folder}.")


if __name__ == "__main__":
    main()
