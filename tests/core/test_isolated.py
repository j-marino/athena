import threading

import pytest

from athena.core import isolated
from athena.tools.ctf.scan import ScanError, analyze_path


def test_findings_stream_back_from_another_process(tmp_path):
    (tmp_path / "a.txt").write_text("flag{isolated}")
    findings = list(isolated.stream(analyze_path, str(tmp_path), "", stop=threading.Event()))
    assert "flag{isolated}" in [finding.title for finding in findings]


def test_errors_are_raised_again_with_their_type(tmp_path):
    with pytest.raises(ScanError, match="Can't find"):
        list(isolated.stream(analyze_path, str(tmp_path / "missing"), "", stop=threading.Event()))


def test_stopping_ends_quietly(tmp_path):
    (tmp_path / "a.txt").write_text("flag{isolated}")
    stop = threading.Event()
    stop.set()
    list(isolated.stream(analyze_path, str(tmp_path), "", stop=stop))  # no error


def test_only_importable_functions_can_be_isolated():
    assert isolated.can_isolate(analyze_path)
    assert not isolated.can_isolate(lambda *_args: iter(()))
