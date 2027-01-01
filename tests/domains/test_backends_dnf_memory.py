"""dnf takes about 200 MB each time, so a small machine runs one at a time."""

import pytest

from athena.domains.system.backends import dnf


@pytest.mark.parametrize(
    ("free_mb", "expected"), [(200, 1), (900, 1), (1300, 2), (16_000, dnf.MAX_AT_ONCE)]
)
def test_how_many_run_together_depends_on_free_memory(monkeypatch, free_mb, expected):
    text = f"MemTotal: 99 kB\nMemAvailable:  {free_mb * 1024} kB\n"
    monkeypatch.setattr(dnf.Path, "read_text", lambda *_args, **_kwargs: text)
    assert dnf.at_once() == expected


def test_unknown_memory_means_one_at_a_time(monkeypatch):
    monkeypatch.setattr(dnf.Path, "read_text", lambda *_args, **_kwargs: "nothing")
    assert dnf.at_once() == 1
