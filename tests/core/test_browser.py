import subprocess

import pytest

from athena.core import browser
from athena.core.browser import MAX_TABS, BrowserError, open_url, open_urls


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "--help",
        "",
        "https://a.test/\x1b[2J",
        "ftp://a",
    ],
)
def test_unsafe_links_are_refused(monkeypatch, url):
    def fail(*_args, **_kwargs):
        raise AssertionError("should not launch")

    monkeypatch.setattr(subprocess, "Popen", fail)
    with pytest.raises(BrowserError, match="Refused"):
        open_url(url)


def test_web_link_is_passed_to_xdg_open(monkeypatch):
    calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda command, **_kw: calls.append(command))
    open_url("https://example.com/a")
    assert calls == [["xdg-open", "https://example.com/a"]]


def test_missing_xdg_open_is_explained(monkeypatch):
    def fail(*_args, **_kwargs):
        raise FileNotFoundError("xdg-open")

    monkeypatch.setattr(subprocess, "Popen", fail)
    with pytest.raises(BrowserError, match="Couldn't open"):
        open_url("https://example.com")


def fake_default_browser(monkeypatch, desktop_file, firefox_path="/usr/bin/firefox"):
    launched = []
    monkeypatch.setattr(browser, "PAUSE_BETWEEN_LINKS", 0)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, stdout=desktop_file),
    )
    monkeypatch.setattr(browser.shutil, "which", lambda _name: firefox_path)
    monkeypatch.setattr(subprocess, "Popen", lambda command, **_kw: launched.append(command))
    return launched


@pytest.mark.parametrize("desktop", ["org.mozilla.firefox.desktop\n", "firefox.desktop\n"])
def test_firefox_gets_one_command_with_a_tab_per_link(monkeypatch, desktop):
    launched = fake_default_browser(monkeypatch, desktop)
    open_urls(["https://a.test/", "https://b.test/"])
    assert launched == [
        ["/usr/bin/firefox", "--new-tab", "https://a.test/", "--new-tab", "https://b.test/"]
    ]


def test_other_browsers_open_each_link_in_turn(monkeypatch):
    launched = fake_default_browser(monkeypatch, "chromium.desktop\n")
    open_urls(["https://a.test/", "https://b.test/"])
    assert launched == [["xdg-open", "https://a.test/"], ["xdg-open", "https://b.test/"]]


def test_firefox_as_default_but_not_on_path_falls_back(monkeypatch):
    launched = fake_default_browser(monkeypatch, "firefox.desktop\n", firefox_path=None)
    open_urls(["https://a.test/"])
    assert launched == [["xdg-open", "https://a.test/"]]


def test_one_bad_link_means_none_are_opened(monkeypatch):
    launched = fake_default_browser(monkeypatch, "firefox.desktop\n")
    with pytest.raises(BrowserError):
        open_urls(["https://a.test/", "file:///etc/passwd"])
    assert launched == []


def test_too_many_tabs_are_refused(monkeypatch):
    launched = fake_default_browser(monkeypatch, "firefox.desktop\n")
    with pytest.raises(BrowserError, match="more than"):
        open_urls(["https://a.test/"] * (MAX_TABS + 1))
    assert launched == []
