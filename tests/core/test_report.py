import io

from rich.console import Console

from athena.core.findings import Finding
from athena.core.flags import is_placeholder_flag
from athena.core.report import print_findings


def printed(findings, **options):
    out = io.StringIO()
    print_findings(Console(file=out, width=100), findings, **options)
    return out.getvalue()


FORMAT = Finding("", "tip", "misc", "Using the flag format TRIAL{...} from README.md", "Says so.")


def removed_lines(count):
    return [
        Finding(
            ".git",
            "clue",
            "forensics",
            f"A commit removed this: line {number}",
            f"line {number}\nRemoved in commit abc\nDeleting a line doesn't remove it.",
            (f"git log -S line{number}",),
        )
        for number in range(count)
    ]


def test_the_stated_format_comes_first_and_examples_are_set_aside():
    text = printed(
        [
            Finding(".git", "flag", "misc", "CTF{...}", "Found in the git history, as plain text."),
            Finding("a", "flag", "misc", "OTHER{real_looking}", "Found as plain text."),
            Finding("README.md", "flag", "misc", "TRIAL{real}", "Found as plain text."),
            FORMAT,
        ]
    )
    assert text.index("TRIAL{real}") < text.index("OTHER{real_looking}")
    assert "Probably just examples, not real flags: CTF{...}" in text
    assert "The flag format is TRIAL{...}, from README.md." in text
    assert "Found 2 possible flags, 1 example flag" in text


def test_placeholders_are_told_from_real_flags():
    for example in ("CTF{...}", "flag{example}", "MYCTF{xxxx}", "flag{your_flag_here}"):
        assert is_placeholder_flag(example)
    for real in ("TRIAL{n0t_3v3ry_jp9_15_4_p1ctur3}", "flag{test_of_time}", "picoCTF{a_b}"):
        assert not is_placeholder_flag(real)


def test_the_summary_merges_similar_clues_and_shows_each_link_once():
    findings = removed_lines(40)
    text = printed(findings)
    assert len(text.splitlines()) < 30
    assert "A commit removed this: 38 more" in text
    assert text.count("Learn:") == 0
    assert "--details" in text


def test_details_keep_everything_but_repeat_no_link():
    text = printed(removed_lines(5), details=True)
    assert all(f"git log -S line{number}" in text for number in range(5))
    assert text.count("Removed in commit abc") == 5
    links = [line.strip() for line in text.splitlines() if "Learn:" in line]
    assert links and len(links) == len(set(links))


def test_the_explanation_after_evidence_is_what_the_summary_shows():
    finding = Finding(
        ".git", "clue", "forensics", "Its history has 2 commits", "abc first\ndef second\nRead it."
    )
    assert "Read it." in printed([finding])
    assert "abc first" not in printed([finding])


def test_saved_files_and_limits_are_never_hidden_in_the_summary():
    text = printed(
        [
            Finding("a", "output", "ctf", "binwalk", "Output:\nsecret output", (), ("/s/x.png",)),
            Finding("b", "warning", "misc", "Too big to read", "It was skipped."),
        ]
    )
    assert "Saved: /s/x.png" in text and "Too big to read" in text
    assert "secret output" not in text


def test_challenge_text_is_not_read_as_markup_or_control_codes():
    evil = "[red]x[/red]\x1b[31m"
    text = printed([Finding("f", "clue", "misc", f"Title {evil}", f"Detail {evil}.")], details=True)
    assert "[red]x[/red]" in text and "\x1b" not in text


def test_nothing_found_says_so():
    assert "Nothing here." in printed([], nothing="Nothing here.")
