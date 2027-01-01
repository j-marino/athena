"""Reading a found stick's image: the `usb` recipes in the sandbox, then Athena's own checks.

Nothing here mounts the image or runs anything from it. The recipes run in `core/sandbox.py`
with the image read-only, and Athena's Python checks (`domains/recon/image.py`) run in the
sandboxed worker (`core/isolated.py`), which sends back only checked JSON.

The partition table recipe runs first. Its output is parsed into plain numbers, and only those
reach the other recipes, as /context/offsets.txt. Nothing is pasted from text into a command.

Recipe output is shown and never kept: these run through `sandbox.run` directly, not the recipe
history, since a stick's file listing can hold its owner's name. Files pulled out with --extract
are copied as plain data into Athena's artifacts folder, as for any recipe.
"""

import re
import shlex
import threading
from dataclasses import dataclass, field
from pathlib import Path

from athena.contract import Action, Check, Finding
from athena.core import distro, isolated, parts, recipe_scan, recipes, sandbox
from athena.core.findings import Finding as FileFinding
from athena.core.sanitize import sanitize, strip_ansi
from athena.domains.recon import image, section

SECTION = "usb"
ORDER = ("partitions", "filesystem", "files", "fat", "archive-list")
MAX_SOURCE_CHARS = 64 * 1024
NEVER_MOUNTED = (
    "Athena reads the image as data, in the sandbox. It's never mounted and nothing on it is run."
)
PACKAGES = {
    "mmls": "sleuthkit",
    "fsstat": "sleuthkit",
    "fls": "sleuthkit",
    "icat": "sleuthkit",
    "mdir": "mtools",
    "7z": "p7zip-plugins",
}
_OFFSET_SUBJECT = re.compile(r"^offset:(\d{1,15})$")
_SPARE_SUBJECT = re.compile(r"^spare_space:(\d{1,18})$")
_PULL_RULES = {
    "recon.image.autorun",
    "recon.image.executables",
    "recon.image.disguised",
    "recon.image.hidden_or_deleted",
}


@dataclass
class ImageResult:
    findings: list[Finding] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    sources: list[dict] = field(default_factory=list)
    files: tuple[str, ...] = ()


def _install_hint(missing: list[str]) -> str:
    system = distro.current()
    names = PACKAGES if system.family in (None, "fedora") else PACKAGES | {"7z": "7zip"}
    packages = sorted({names.get(program, program) for program in missing})
    return distro.install_hint(" ".join(packages), system)


def read(path: Path, extract: bool = False, stop: threading.Event | None = None) -> ImageResult:
    """Run the recipes and the checks on an image, and return what they found."""
    stop = stop or threading.Event()
    result = ImageResult()
    loaded = recipes.load_section(SECTION)
    names = (*ORDER, "extract") if extract else ORDER
    offsets: list[int] | None = None
    fls_text = ""
    can_sandbox = sandbox.available()
    for name in names:
        recipe = loaded.get(name)
        check_id = f"recon.image.recipe.{name.replace('-', '_')}"
        if recipe is None or not recipe.enabled:
            result.checks.append(Check(check_id, "skipped", f"The {name} recipe is turned off."))
            continue
        commands = recipe.commands_for(path)
        missing = recipe.missing_programs()
        if missing or not can_sandbox:
            why = (
                f"{recipe.title} needs {', '.join(missing)}, which isn't installed. To add it: "
                f"{_install_hint(missing)}"
                if missing
                else f"{recipe.title} wasn't run: {recipe_scan.NO_SANDBOX}"
            )
            result.checks.append(Check(check_id, "skipped", why))
            result.sources.append(_source(name, recipe.title, commands, None, why))
            continue
        extra = {"offsets.txt": image.offsets_file(offsets)} if offsets else None
        out_dir = None
        if recipe.keeps_files:
            job = recipe_scan.Job(recipe, path, sanitize(path.name))
            out_dir = recipe_scan.artifacts_dir(SECTION, job)
        try:
            run = sandbox.run(recipe.script_for(path), path, recipe.timeout, stop, extra, out_dir)
        except OSError as exc:
            result.checks.append(Check(check_id, "failed", f"{recipe.title} couldn't run: {exc}"))
            continue
        text = sanitize(strip_ansi(run.output))
        if run.timed_out:
            result.checks.append(
                Check(
                    check_id, "failed", f"{recipe.title} ran out of time after {recipe.timeout} s."
                )
            )
        else:
            result.checks.append(Check(check_id, "ran", f"{recipe.title} ran in the sandbox."))
        result.sources.append(_source(name, recipe.title, commands, run.exit_code, text))
        if name == "partitions":
            # Plain numbers only, parsed and range-checked, reach the other recipes.
            offsets = image.offsets_from_mmls(run.output)
        elif name == "files":
            fls_text = run.output
        elif name == "extract":
            result.files = run.files
    result.findings += _python_checks(path, stop, result, fls_text, extract)
    if extract:
        result.findings.append(_extracted(result.files))
    else:
        result.findings.append(_extract_tip(path))
    return result


def _source(name: str, title: str, commands, exit_code, text: str) -> dict:
    shown = text if len(text) <= MAX_SOURCE_CHARS else text[:MAX_SOURCE_CHARS] + "\n... cut short"
    return {
        "id": f"recipe.{name}",
        "title": title,
        "commands": list(commands),
        "exit_code": exit_code,
        "output": shown,
    }


def _python_checks(
    path: Path, stop: threading.Event, result: ImageResult, fls_text: str, extract: bool
) -> list[Finding]:
    found: list[Finding] = []
    unread: set[int] = set()
    try:
        streamed = list(isolated.stream(image.scan, str(path), stop=stop))
    except (isolated.IsolationError, OSError) as exc:
        result.checks.append(
            Check("recon.image.checks", "failed", f"Athena's checks failed: {exc}")
        )
        streamed = []
    else:
        result.checks.append(
            Check("recon.image.checks", "ran", "Athena's own checks read the image as data.")
        )
    for item in streamed:
        if item.rule == image.META_UNREAD and (match := _OFFSET_SUBJECT.match(item.path)):
            unread.add(int(match[1]))
        converted = _convert(item, path, extract)
        if converted is not None:
            found.append(converted)
    # For filesystems Athena's own reader doesn't know, judge what fls listed instead.
    listed = image.entries_from_fls(fls_text) if fls_text else {}
    for offset in sorted(unread & set(listed)):
        volume = image.Volume(offset, entries=listed[offset])
        for hit in image.judge([volume]):
            item = FileFinding(
                f"{hit.subject}@{offset}",
                "clue",
                image.CATEGORY,
                hit.title,
                hit.detail,
                rule=hit.rule,
            )
            converted = _convert(item, path, extract)
            if converted is not None:
                found.append(converted)
    return found


def _convert(item: FileFinding, path: Path, extract: bool = False) -> Finding | None:
    """A worker's finding as a recon finding. Severity and commands come from here, not it."""
    if item.title == isolated.NO_SANDBOX_TITLE:
        return section.finding(
            "recon.image.no_sandbox",
            "worker",
            "medium",
            "certain",
            "bubblewrap couldn't start a sandbox here.",
            "Athena's checks ran without a sandbox",
            "Saw: bubblewrap isn't installed or can't run here.\nMeans: Athena's own checks read "
            "the image with your normal access. They only parse it as data, but a sandbox keeps "
            f"a bug in that from reaching your files.\nDo: {distro.install_hint('bubblewrap')}",
        )
    if item.rule not in image.RULES:
        return None
    severity, confidence, basis = image.RULES[item.rule]
    actions: list[Action] = []
    quoted = shlex.quote(str(path))
    if item.rule in _PULL_RULES and not extract:
        actions.append(
            Action(
                "extract",
                "Pull the files out as data, to read in the sandbox",
                ("athena", "recon", "usb", "image", str(path), "--extract"),
                effect="user_change",
            )
        )
    if match := _SPARE_SUBJECT.match(item.path.split("@", 1)[0]):
        start = int(match[1]) + 1
        actions.append(
            Action("look", "Look at those bytes", (f"tail -c +{start} {quoted} | xxd | less",))
        )
    return section.finding(
        item.rule,
        sanitize(item.path),
        severity,
        confidence,
        basis,
        sanitize(item.title),
        sanitize(item.detail),
        *actions,
        external=True,
    )


def _extract_tip(path: Path) -> Finding:
    return section.finding(
        "recon.image.extract",
        "extract",
        "info",
        "certain",
        "A choice, not something found.",
        "To read the files themselves, pull them out",
        "Saw: Athena listed the files without copying any out.\nMeans: to look inside one, it "
        "has to be copied out of the image first. Athena does that in the sandbox, as plain "
        "data that can't be run.\nDo: run the command below, then hand the files to the CTF "
        "tools, which look inside them in the same sandbox.",
        Action(
            "extract",
            "Pull the files out",
            ("athena", "recon", "usb", "image", str(path), "--extract"),
            effect="user_change",
        ),
    )


def _extracted(files: tuple[str, ...]) -> Finding:
    if not files:
        return section.finding(
            "recon.image.extracted",
            "extract",
            "info",
            "certain",
            "From the Pull files out recipe.",
            "No files were pulled out",
            "Saw: the Pull files out recipe saved nothing.\nMeans: Sleuth Kit found no files, "
            "or couldn't run. The list of checks below says which.\nDo: read the Files recipe's "
            "output to see what's there.",
        )
    folder = str(Path(files[0]).parent)
    listed = "\n".join(f"  {Path(name).name}" for name in files[:20])
    more = f"\n  and {len(files) - 20} more" if len(files) > 20 else ""
    actions: list[Action] = []
    if parts.installed().get("ctf"):
        do = (
            "the CTF tools can look inside them, in the sandbox: they search for hidden data, "
            "metadata and anything encoded. Run the commands below."
        )
        actions.append(
            Action("analyze", "Look inside all of them", ("athena", "ctf", "analyze", folder))
        )
        actions += [
            Action(
                f"analyze{n}", f"Look inside {Path(name).name}", ("athena", "ctf", "analyze", name)
            )
            for n, name in enumerate(files[:10], 1)
        ]
    else:
        do = f"to look inside them, add the CTF part. {parts.not_installed_message('ctf')}"
    return section.finding(
        "recon.image.extracted",
        "extract",
        "info",
        "certain",
        "From the Pull files out recipe.",
        f"Pulled out {len(files)} file{'s' if len(files) != 1 else ''}",
        f"Saw: saved in {folder}:\n{listed}{more}\nMeans: they're plain copies, never marked "
        "as programs. They came from a stranger's stick, so don't open them outside the "
        f"sandbox.\nDo: {do}",
        *actions,
    )
