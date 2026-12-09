"""Reads what the compiler and tests said, and explains it next to the real text.

The compiler's own words are always shown, never replaced: learning to read them is part of what
this teaches. Spans come from `cargo --message-format=json`, so they point at your own code. They
also carry the lines of source, so Athena doesn't have to open your files to show them.

All of this is untrusted text from a program someone wrote, and is cleaned on the way in.
"""

import json
import re
import textwrap
from dataclasses import dataclass, field

from athena.core.sanitize import sanitize, strip_ansi

MAX_SHOWN = 3
WIDTH = 78
HIDDEN_PREFIX = "tests/athena_"
_TEST_LINE = re.compile(r"^test (\S+)(?: - .*)? \.\.\. (ok|FAILED|ignored)", re.MULTILINE)
_FAILURE_HEADER = re.compile(r"^---- (\S+) stdout ----$", re.MULTILINE)
_PANIC = re.compile(r"panicked at ([^\n]*?):\n(.*?)(?=\nnote: |\n\n|\Z)", re.DOTALL)
_SIGNAL = re.compile(r"\(signal: (\d+), ([A-Z0-9]+)[^)]*\)")


def clean(text: str) -> str:
    return sanitize(strip_ansi(text))


@dataclass(frozen=True)
class Span:
    file: str
    line: int
    column: int
    label: str
    primary: bool
    source: str


@dataclass(frozen=True)
class Diagnostic:
    level: str
    code: str
    message: str
    rendered: str
    spans: tuple[Span, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def in_athenas_tests(self) -> bool:
        return any(span.primary and span.file.startswith(HIDDEN_PREFIX) for span in self.spans)


@dataclass(frozen=True)
class TestFailure:
    name: str
    message: str
    where: str = ""

    @property
    def readable(self) -> str:
        return self.name.rsplit("::", 1)[-1].replace("_", " ")


@dataclass(frozen=True)
class TestRun:
    passed: tuple[str, ...] = ()
    failed: tuple[TestFailure, ...] = ()
    crash: str = ""


@dataclass
class Compiled:
    diagnostics: list[Diagnostic] = field(default_factory=list)
    other: list[str] = field(default_factory=list)

    @property
    def errors(self) -> list[Diagnostic]:
        return [item for item in self.diagnostics if item.level == "error"]

    @property
    def warnings(self) -> list[Diagnostic]:
        return [item for item in self.diagnostics if item.level == "warning"]


def _span(data: dict) -> Span:
    lines = data.get("text") or [{}]
    return Span(
        file=clean(str(data.get("file_name", ""))),
        line=int(data.get("line_start", 0)),
        column=int(data.get("column_start", 0)),
        label=clean(str(data.get("label") or "")),
        primary=bool(data.get("is_primary")),
        source=clean(str(lines[0].get("text", ""))),
    )


def _diagnostic(message: dict) -> Diagnostic | None:
    level = message.get("level", "")
    code = (message.get("code") or {}).get("code", "") or ""
    spans = tuple(_span(item) for item in message.get("spans", []))
    # "aborting due to 1 previous error" and the like, which only repeat what came before.
    if not spans and not code:
        return None
    notes = tuple(
        f"{child.get('level', 'note')}: {clean(str(child.get('message', '')))}"
        for child in message.get("children", [])
        if child.get("message")
    )
    return Diagnostic(
        level=str(level).replace("error: internal compiler error", "error"),
        code=clean(str(code)),
        message=clean(str(message.get("message", ""))),
        rendered=clean(str(message.get("rendered", ""))).rstrip(),
        spans=spans,
        notes=notes,
    )


def parse_cargo_json(output: str) -> Compiled:
    """Lines from --message-format=json. Others are cargo's own errors, and are kept as they are."""
    found = Compiled()
    seen: set[tuple] = set()
    for line in output.splitlines():
        if not line.startswith("{"):
            if line.strip() and not line.lstrip().startswith(
                ("Compiling", "Finished", "warning: build", "Blocking", "Checking", "Locking")
            ):
                found.other.append(clean(line))
            continue
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if data.get("reason") != "compiler-message":
            continue
        item = _diagnostic(data.get("message", {}))
        if item is None:
            continue
        # A library is built twice, for itself and its tests, and says the same both times.
        key = (item.code, item.message, tuple((s.file, s.line, s.column) for s in item.spans))
        if key not in seen:
            seen.add(key)
            found.diagnostics.append(item)
    return found


def parse_plain(output: str) -> Compiled:
    return Compiled(other=[clean(line) for line in output.splitlines() if line.strip()])


def parse_libtest(output: str) -> TestRun:
    """What `cargo test` printed. libtest's JSON output is unstable, so this reads its text."""
    text = clean(output)
    passed = tuple(name for name, state in _TEST_LINE.findall(text) if state == "ok")
    failed_names = [name for name, state in _TEST_LINE.findall(text) if state == "FAILED"]
    failures: dict[str, TestFailure] = {}
    headers = list(_FAILURE_HEADER.finditer(text))
    for index, header in enumerate(headers):
        end = headers[index + 1].start() if index + 1 < len(headers) else len(text)
        body = text[header.end() : end].split("\nfailures:\n", 1)[0]
        # A test can panic on another thread first, so every message counts, not only the first.
        panics = _PANIC.findall(body)
        said = dict.fromkeys(text.strip() for _, text in panics)
        message = "\n".join(said) if said else body.strip()
        where = panics[-1][0] if panics else ""
        failures[header.group(1)] = TestFailure(header.group(1), message[:1500], where)
    # An overflow also ends with SIGABRT, and the overflow is what's worth saying.
    crash = ""
    match = _SIGNAL.search(text)
    if "has overflowed its stack" in text:
        crash = "stack overflow"
    elif match:
        crash = match.group(2)
    return TestRun(
        passed=passed,
        failed=tuple(failures.get(name, TestFailure(name, "")) for name in failed_names),
        crash=crash,
    )


_CRASHES = {
    "SIGSEGV": "Your program touched memory it doesn't own, and the system stopped it. In Rust "
    "this only happens in unsafe code, or by running out of stack.",
    "SIGABRT": "Your program stopped itself. The usual causes in Rust are a panic while already "
    "panicking, memory freed twice, or a damaged heap, which unsafe code can cause.",
    "SIGILL": "The program hit an instruction that means it can't go on. Rust's allocation and "
    "overflow checks can stop a program this way.",
    "SIGKILL": "The system stopped your program, usually because it used too much memory.",
    "stack overflow": "A function kept calling itself and ran out of stack.",
}


def crash_text(name: str) -> str:
    return _CRASHES.get(name, f"Your program ended with the signal {name}.")


def _wrapped(text: str, indent: str = "", width: int = WIDTH) -> list[str]:
    lines: list[str] = []
    for paragraph in text.split("\n"):
        lines += textwrap.wrap(
            paragraph, width, initial_indent=indent, subsequent_indent=indent
        ) or [""]
    return lines


def timeline(item: Diagnostic) -> list[str]:
    """What the compiler marked in your code, top to bottom, on a rail.

    A borrow error is about the order things happen in. This shows it from the real spans.
    """
    spans = [span for span in item.spans if span.line > 0]
    if not spans:
        return []
    ordered = sorted(spans, key=lambda span: (span.file, span.line, span.column))
    lines: list[str] = []
    current = None
    for index, span in enumerate(ordered):
        if span.file != current:
            current = span.file
            lines.append(f"  {current}")
        is_last = index == len(ordered) - 1
        lines.append(f"{span.line:>5} │ {span.source.rstrip()}"[:WIDTH])
        mark = "✗" if span.primary else "●"
        corner = "└" if is_last else "├"
        label = span.label or ("the problem is here" if span.primary else "")
        wrapped = textwrap.wrap(label, WIDTH - 11) or [""]
        lines.append(f"      {corner}─{mark} {wrapped[0]}".rstrip())
        rail = " " if is_last else "│"
        lines += [f"      {rail}   {more}" for more in wrapped[1:]]
    return lines


def explain(item: Diagnostic, errors: dict, error_link: str) -> list[str]:
    """One error: what it means, where it is, and then the compiler's own words."""
    lines: list[str] = []
    known = errors.get(item.code)
    if item.in_athenas_tests:
        lines += _wrapped(
            "This is in Athena's tests, which use your code the way the goal describes. It "
            "usually means a name or a function's signature isn't what the goal asked for."
        )
        lines.append("")
    if known:
        lines.append(f"In plain English ({item.code}: {known['title']}):")
        lines += _wrapped(known["plain"], "  ")
        if known.get("try"):
            lines += ["", "What to try:", *_wrapped(known["try"], "  ")]
        lines.append("")
    elif item.code:
        lines += _wrapped(
            f"Athena has no note on {item.code} yet, so read the compiler's words below. "
            f"rustc --explain {item.code} says more."
        )
        lines.append("")
    picture = timeline(item)
    if picture:
        lines += ["What the compiler marked in your code, in order:", *picture, ""]
    lines += ["The compiler's own words:", item.rendered or item.message]
    if item.code and error_link:
        lines += ["", "More: " + error_link.format(code=item.code)]
    return lines


def explain_all(found: Compiled, errors: dict, error_link: str, kind: str = "errors") -> list[str]:
    chosen = found.errors or found.warnings
    lines: list[str] = []
    for number, item in enumerate(chosen[:MAX_SHOWN], 1):
        if len(chosen) > 1:
            lines += [f"--- {number} of {len(chosen)} ---"]
        lines += explain(item, errors, error_link)
        lines.append("")
    if len(chosen) > MAX_SHOWN:
        lines.append(f"And {len(chosen) - MAX_SHOWN} more {kind}. Fix these first: one often")
        lines.append("causes the others.")
    return lines
