"""Reading what the compiler and tests said, and explaining it beside their real words."""

import json

from athena.tools.systems import diagnostics, levels


def compiler_message(**fields):
    message = {
        "level": "error",
        "message": "borrow of moved value: `entry`",
        "code": {"code": "E0382"},
        "rendered": "error[E0382]: borrow of moved value\x1b[0m",
        "children": [{"level": "help", "message": "consider cloning"}],
        "spans": [
            {
                "file_name": "src/lib.rs",
                "line_start": 5,
                "column_start": 5,
                "label": "value borrowed here after move",
                "is_primary": True,
                "text": [{"text": "    entry.len()"}],
            },
            {
                "file_name": "src/lib.rs",
                "line_start": 4,
                "column_start": 14,
                "label": "value moved here",
                "is_primary": False,
                "text": [{"text": "    log.push(entry);"}],
            },
        ],
    }
    return json.dumps({"reason": "compiler-message", "message": {**message, **fields}})


def test_it_reads_json_and_ignores_duplicates_and_noise():
    output = "\n".join(
        [
            compiler_message(),
            compiler_message(),
            '{"reason":"build-finished","success":false}',
            "   Compiling level v0.1.0",
            "{not json",
            compiler_message(code=None, spans=[], message="aborting due to 1 previous error"),
        ]
    )
    found = diagnostics.parse_cargo_json(output)
    assert [item.code for item in found.errors] == ["E0382"]
    assert "\x1b" not in found.errors[0].rendered


def test_the_timeline_runs_in_source_order_and_marks_the_problem():
    item = diagnostics.parse_cargo_json(compiler_message()).errors[0]
    lines = diagnostics.timeline(item)
    text = "\n".join(lines)
    assert text.index("value moved here") < text.index("value borrowed here after move")
    assert "●" in text and "✗" in text
    assert all(len(line) <= diagnostics.WIDTH for line in lines)


def test_the_real_words_are_shown_beside_the_plain_ones():
    item = diagnostics.parse_cargo_json(compiler_message()).errors[0]
    subject = levels.subject_info("rust")
    text = "\n".join(diagnostics.explain(item, subject.errors, subject.error_link))
    assert "In plain English" in text
    assert "error[E0382]" in text, "the compiler's own words must never be hidden"
    assert "https://doc.rust-lang.org/error_codes/E0382.html" in text


def test_an_unknown_code_says_so_and_does_not_guess():
    item = diagnostics.parse_cargo_json(compiler_message(code={"code": "E9999"})).errors[0]
    text = "\n".join(diagnostics.explain(item, {}, ""))
    assert "no note on E9999" in text and "In plain English" not in text


def test_an_error_in_athenas_tests_says_where_it_is():
    span = {
        "file_name": "tests/athena_x.rs",
        "line_start": 1,
        "column_start": 1,
        "is_primary": True,
        "text": [{"text": "x"}],
    }
    item = diagnostics.parse_cargo_json(compiler_message(spans=[span])).errors[0]
    assert item.in_athenas_tests
    assert "Athena's tests" in "\n".join(diagnostics.explain(item, {}, ""))


LIBTEST = """\
running 2 tests
test good ... ok
test bad_thing ... FAILED

failures:

---- bad_thing stdout ----

thread '<unnamed>' panicked at tests/a.rs:3:5:
first message
note: run with `RUST_BACKTRACE=1`

thread 'bad_thing' panicked at tests/a.rs:9:5:
assertion failed: second message

failures:
    bad_thing

test result: FAILED. 1 passed; 1 failed
"""


def test_it_reads_test_results_and_keeps_every_panic():
    run = diagnostics.parse_libtest(LIBTEST)
    assert run.passed == ("good",)
    assert run.failed[0].readable == "bad thing"
    assert "first message" in run.failed[0].message
    assert "second message" in run.failed[0].message


def test_a_crash_is_named_in_plain_words():
    run = diagnostics.parse_libtest("process didn't exit (signal: 11, SIGSEGV: invalid memory)")
    assert run.crash == "SIGSEGV"
    overflow = "thread has overflowed its stack\n(signal: 6, SIGABRT: process abort signal)"
    assert diagnostics.parse_libtest(overflow).crash == "stack overflow"
    assert "ran out of stack" in diagnostics.crash_text("stack overflow")
