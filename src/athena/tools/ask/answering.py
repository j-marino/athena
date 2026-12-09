"""Turning a match into an answer: text to show, and data for scripts."""

from athena.core import ask, learning, parts
from athena.core.sanitize import sanitize

UNKNOWN = (
    "I don't have an answer for that. I match questions against a written list, so I'll miss some "
    "phrasings. Try other words, or see: athena overview, athena explain"
)


def _options(matches: list[ask.Match]) -> list[tuple[int, str, str]]:
    return [(2, f"- {match.entry.question}", "") for match in matches]


def _entry_lines(entry: ask.Entry) -> tuple[list[tuple[int, str, str]], object]:
    """What to show for a matched question, and the report behind it, if checks ran."""
    found = []
    report = None
    if entry.says:
        found.append((0, entry.says, ""))
    if entry.sections:
        provider = parts.provider("answers")
        if provider is None:
            found.append((0, parts.not_installed_message("linux"), "yellow"))
        else:
            report = provider.report(entry.sections, entry.rules)
            found += provider.lines(report)
    if entry.lesson and not entry.sections:
        lesson = learning.lessons().get(entry.lesson)
        if lesson:
            found.append((0, lesson[1], ""))
    elif entry.lesson:
        found.append((0, f"Learn more: athena explain {entry.lesson}", "dim"))
    return found, report


def respond(question: str) -> tuple[list[tuple[int, str, str]], dict, int]:
    """Lines of indent, text and style, a dict for --json, and an exit code."""
    result = ask.answer(question)
    data: dict = {"question": sanitize(result.question), "kind": result.kind}
    lines: list[tuple[int, str, str]] = []
    code = 0
    if result.kind == "flags":
        data["flags"] = [
            {"program": note.program, "flag": note.flag, "means": note.meaning}
            for note in result.notes
        ]
        lines += [(0, f"{note.program} {note}", "") for note in result.notes]
    elif result.kind == "answered":
        entry = result.best.entry
        data["matched"] = {"id": entry.id, "question": entry.question, "score": result.best.score}
        lines.append((0, f'Answering: "{entry.question}"', "dim"))
        body, report = _entry_lines(entry)
        lines += body
        if report is not None:
            data["report"] = report.to_dict(stable=False)
    elif result.kind == "unsure":
        data["options"] = [
            {"id": m.entry.id, "question": m.entry.question, "score": m.score}
            for m in [result.best, *result.others]
        ]
        lines.append((0, "I'm not sure which you mean. Did you mean one of these?", "yellow"))
        lines += _options([result.best, *result.others])
        code = 1
    elif result.kind == "not_installed":
        data["part"] = result.part
        title = parts.catalogue().get(result.part, {}).get("title", result.part)
        lines.append(
            (
                0,
                f"That's covered by the {title} part, which isn't installed. "
                f"To add it: athena install {result.part}",
                "yellow",
            )
        )
        code = 5
    else:
        lines.append((0, UNKNOWN, "yellow"))
        code = 1
    return [(indent, sanitize(text), style) for indent, text, style in lines], data, code
