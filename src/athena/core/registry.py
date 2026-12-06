"""Finds the tools in `athena/tools/`, so adding a tool only means adding a folder."""

import importlib
import pkgutil
from dataclasses import dataclass, field

from athena.core.tool import Tool

TOOLS_PACKAGE = "athena.tools"


@dataclass(frozen=True)
class Discovery:
    tools: list[Tool] = field(default_factory=list)
    # Maps a tool's folder name to why it couldn't load.
    failures: dict[str, str] = field(default_factory=dict)


def discover(package_name: str = TOOLS_PACKAGE) -> Discovery:
    """Load every tool package. A tool that fails to load doesn't affect the others."""
    package = importlib.import_module(package_name)
    result = Discovery()
    for info in sorted(pkgutil.iter_modules(package.__path__), key=lambda item: item.name):
        if not info.ispkg or info.name.startswith("_"):
            continue
        try:
            result.tools.append(_load(package_name, info.name))
        # A tool can fail in any way while importing, such as a missing optional dependency.
        except Exception as exc:
            result.failures[info.name] = f"{type(exc).__name__}: {exc}"
    return result


def _load(package_name: str, folder: str) -> Tool:
    module = importlib.import_module(f"{package_name}.{folder}")
    tool = getattr(module, "TOOL", None)
    if not isinstance(tool, Tool):
        raise TypeError("the package must define TOOL = Tool(...)")
    if tool.name != folder:
        raise ValueError(f"TOOL.name is {tool.name!r} but the folder is {folder!r}")
    return tool
