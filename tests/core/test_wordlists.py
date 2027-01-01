import contextlib
import hashlib
import io
import json
import tarfile

import httpx
import pytest

from athena.core import recipe_scan, recipes, sandbox
from athena.domains.ctf import wordlists
from athena.domains.ctf.wordlists import Entry, WordlistError

needs_sandbox = pytest.mark.skipif(not sandbox.available(), reason="needs bubblewrap")


def entry(data: bytes, **changes) -> Entry:
    values = {
        "name": "tiny",
        "category": "passwords",
        "title": "Tiny",
        "description": "d",
        "url": "https://example.invalid/tiny.txt",
        "compression": "none",
        "member": None,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "lines": 2,
        "licence": "MIT",
        "default": True,
    }
    values.update(changes)
    return Entry(**values)


@pytest.fixture
def serve(monkeypatch):
    """Makes httpx.stream return the given bytes, without any network."""

    def install(data: bytes, status: int = 200):
        @contextlib.contextmanager
        def fake_stream(method, url, **_options):
            yield httpx.Response(status, content=data)

        monkeypatch.setattr(httpx, "stream", fake_stream)

    return install


def test_a_download_is_checked_saved_and_chosen(serve):
    data = b"hunter2\npassword\n"
    serve(data)
    path = wordlists.download(entry(data))
    assert path == wordlists.root() / "passwords" / "tiny.txt"
    assert path.read_bytes() == data
    assert wordlists.chosen("passwords") == path


def test_a_changed_file_is_refused_and_not_kept(serve):
    serve(b"something else\n")
    with pytest.raises(WordlistError, match="checksum"):
        wordlists.download(entry(b"hunter2\n", bytes=100))
    assert not (wordlists.root() / "passwords" / "tiny.txt").exists()


def test_downloads_bigger_than_expected_stop(serve):
    serve(b"x" * 1000)
    with pytest.raises(WordlistError, match="bigger"):
        wordlists.download(entry(b"x" * 10))


def test_only_the_named_member_of_an_archive_is_used(serve, tmp_path):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, content in (("../escape.txt", b"evil"), ("rockyou.txt", b"letmein\n")):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    data = buffer.getvalue()
    serve(data)
    path = wordlists.download(entry(data, compression="tar.gz", member="rockyou.txt"))
    assert path.read_bytes() == b"letmein\n"
    assert not (wordlists.root() / "escape.txt").exists()
    assert not (wordlists.root().parent / "escape.txt").exists()


def test_your_own_lists_are_used_but_never_replaced_or_removed(serve):
    own = wordlists.root() / "passwords" / "tiny.txt"
    own.parent.mkdir(parents=True)
    own.write_text("mine\n")
    serve(b"theirs\n")
    with pytest.raises(WordlistError, match="your own"):
        wordlists.download(entry(b"theirs\n"))
    with pytest.raises(WordlistError, match="Your own files"):
        wordlists.remove("tiny.txt")
    assert own.read_text() == "mine\n"
    [item] = wordlists.installed()
    assert item.entry is None and wordlists.chosen("passwords") == own


def test_you_can_choose_which_list_recipes_use(serve):
    serve(b"a\n")
    wordlists.download(entry(b"a\n"))
    mine = wordlists.root() / "passwords" / "mine.txt"
    mine.write_text("b\n")
    wordlists.set_default("passwords", "mine.txt")
    assert wordlists.chosen("passwords") == mine
    assert json.loads(wordlists.settings_file().read_text())["default"]["passwords"] == "mine.txt"
    text, missing = wordlists.fill("john --wordlist={wordlist:passwords} x", inside_sandbox=True)
    assert text == "john --wordlist=/wordlists/passwords/mine.txt x" and missing == []


def test_the_catalogue_is_complete_and_pinned():
    entries = wordlists.catalogue()
    assert {entry.category for entry in entries} == set(wordlists.CATEGORIES)
    for category in wordlists.CATEGORIES:
        assert sum(e.default for e in entries if e.category == category) == 1
    assert all(e.url.startswith("https://") and len(e.sha256) == 64 for e in entries)
    assert len({e.name for e in entries}) == len(entries)


@pytest.fixture
def section(monkeypatch, tmp_path):
    folder = tmp_path / "builtin"
    monkeypatch.setattr(recipes, "BUILTIN_DIR", folder)

    def add(name, text):
        (folder / "ctf").mkdir(parents=True, exist_ok=True)
        (folder / "ctf" / f"{name}.sh").write_text(text)

    return add


def test_a_recipe_without_its_wordlist_explains_how_to_get_one(section, tmp_path):
    section("crack", "# athena: title = Crack it\nhead -n1 {wordlist:passwords}; cat {file}")
    (tmp_path / "a.txt").write_text("x")
    [tip] = list(recipe_scan.scan("ctf", str(tmp_path / "a.txt")))
    assert tip.kind == "tip" and tip.title == "Crack it needs a passwords wordlist"
    assert tip.commands == ("athena wordlists get rockyou",)


@needs_sandbox
def test_recipes_can_read_wordlists_in_the_sandbox(section, tmp_path, serve):
    serve(b"flag{from_the_list}\n")
    wordlists.download(entry(b"flag{from_the_list}\n"))
    section("crack", "head -n1 {wordlist:passwords} && wc -c < {file}")
    (tmp_path / "a.txt").write_text("x")
    titles = {f.title for f in recipe_scan.scan("ctf", str(tmp_path / "a.txt"))}
    assert "flag{from_the_list}" in titles


def test_your_copy_notices_when_athenas_recipe_changes(section):
    section("look", "# athena: title = Look\nstrings {file}")
    original = recipes.load_section("ctf").get("look")
    copy = recipes.copy_for_editing(original)
    assert copy.read_text().startswith("# athena: based-on = ")
    assert not recipes.load_section("ctf").get("look").builtin_changed
    section("look", "# athena: title = Look\nstrings -a {file}")  # An update changes it.
    mine = recipes.load_section("ctf").get("look")
    assert mine.builtin_changed and "changed since you copied" in mine.origin
    assert "strings {file}" in copy.read_text()  # Yours is untouched.
