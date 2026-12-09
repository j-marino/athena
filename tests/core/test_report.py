import io

from rich.console import Console

from athena.core.findings import Finding
from athena.core.report import print_findings
from athena.domains.ctf import next_steps
from athena.domains.ctf.flags import is_placeholder_flag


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
    assert "A commit removed this: 39 more" in text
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


def test_the_example_a_format_came_from_is_not_called_a_flag():
    example_format = Finding(
        "",
        "tip",
        "misc",
        "Using the flag format TRIAL{...} from README.md",
        "The description gives the flag format (its example flag uses it), so Athena looks.",
    )
    flag = Finding("README.md", "flag", "misc", "TRIAL{from_the_docs}", "Found as plain text.")
    text = printed([flag, example_format])
    assert "Found 0 possible flags, 1 example flag" in text
    assert "Probably just examples, not real flags: TRIAL{from_the_docs}" in text
    # When the format is stated in words, a flag beside it could be the real one.
    assert "Found 1 possible flag," in printed([flag, FORMAT])
    # A flag in the format, found anywhere else, is what the format was for.
    elsewhere = Finding("secret.bin", "flag", "misc", "TRIAL{real}", "Found as plain text.")
    assert "Found 1 possible flag, 1 example flag" in printed([flag, elsewhere, example_format])


def test_the_same_clue_on_copies_of_a_file_is_one_step():
    clues = [
        Finding(name, "clue", "stego", "Its first bytes aren't right", "Fix it.") for name in "ab"
    ]
    assert next_steps.plan(clues).steps == clues[:1]


def test_it_is_obvious_how_to_change_the_flag_format():
    flag = Finding("a", "flag", "misc", "TRIAL{real}", "Found as plain text.")
    assert "--flag-prefix PREFIX" in printed([flag, FORMAT])


def test_flags_outside_the_format_share_one_line():
    others = [Finding("x", "flag", "misc", f"OTHER{{a{n}_b}}", "Found.") for n in range(9)]
    flag = Finding("a", "flag", "misc", "TRIAL{real}", "Found as plain text.")
    text = printed([*others, flag, FORMAT])
    assert "Not in that format: OTHER{a0_b}" in text and "and 5 more" in text
    assert "OTHER{a8_b}" not in text
    assert "OTHER{a8_b}" in printed([*others, flag, FORMAT], details=True)


def test_the_same_idea_on_several_files_is_one_line():
    tips = [
        Finding(n, "tip", "misc", "Long encoded string", "Try decoding it.") for n in ("a", "b")
    ]
    text = printed(tips)
    assert text.count("Long encoded string") == 1 and "(a, b)" in text
