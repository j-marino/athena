"""Files that are refused, duplicates, links, time limits and what may be shared."""

import pytest

from athena.domains.library import format as fmt
from athena.domains.library import store
from athena.tools.lib import ops


def rejected():
    return {row["file"].rsplit("--", 1)[-1]: row["reason"] for row in ops.status()["rejected"]}


def test_links_large_files_and_duplicates_are_reported(project, tmp_path, write_entry):
    root = store.personal().root
    outside = write_entry(tmp_path / "outside", "A-00000000000a")
    write_entry(root, "A-000000000001")
    (root / "entries" / "attempts" / "x--A-00000000000a.md").symlink_to(outside)
    write_entry(root, "A-00000000000b", raw=b"x" * (store.MAX_ENTRY_BYTES + 1))
    write_entry(root, "A-00000000000c")
    copy = root / "entries" / "attempts" / "copy--A-00000000000c.md"
    copy.write_bytes((root / "entries/attempts/2027-01-x--A-00000000000c.md").read_bytes())
    found = rejected()
    assert "symbolic link" in found["A-00000000000a.md"]
    assert "64 KiB" in found["A-00000000000b.md"]
    assert "duplicate id" in found["A-00000000000c.md"]
    assert [item.entry.id for item in ops.query("wifi")] == ["A-000000000001"]


def test_a_project_library_cannot_link_out_of_the_project(project, tmp_path):
    (tmp_path / "elsewhere" / "library").mkdir(parents=True)
    (project / ".athena").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(store.Rejected):
        ops.record("finding", "Escape", scope="project")
    assert list((tmp_path / "elsewhere" / "library").iterdir()) == []


def test_the_layout(project):
    made = ops.record("attempt", "Reload the Wi-Fi driver!", outcome="dead-end", scope="project")
    root = project / ".athena" / "library"
    assert (root / ".gitattributes").read_text() == "* text=auto eol=lf\n"
    (path,) = (root / "entries" / "attempts").iterdir()
    assert path.name.endswith(f"-reload-the-wi-fi-driver--{made['id']}.md")
    assert path.read_text().startswith("---json\n")
    assert store.personal().root.exists() is False
    outside = ops.record("finding", "Kept outside", scope="project", external=True)
    assert outside["external"] and not outside["file"].startswith(str(project))
    assert {item.entry.id for item in ops.query("kept outside")} == {outside["id"]}


def test_near_duplicates_confirm_the_first_and_neighbours_are_suggested(project):
    text = "The iwlwifi module hangs when it is reloaded while connected"
    first = ops.record("attempt", "Reloading iwlwifi hangs", summary=text, created_by="a1")
    # The author saying it again adds nothing.
    again = ops.record("attempt", "Reloading iwlwifi hangs", summary=text, created_by="a1")
    assert again["id"] == first["id"] and again["merged"] and not again["confirmed"]
    # Two other agents finding the same thing corroborate it.
    for name in ("a2", "a3"):
        same = ops.record("attempt", "Reloading iwlwifi hangs", summary=text, created_by=name)
        assert same["id"] == first["id"] and same["confirmed"]
    item = ops.show(first["id"])[0]
    assert item.confirmers == ("a2", "a3") and item.corroborated and not item.trusted
    kept = ops.record("attempt", "Reloading iwlwifi hangs", summary=text, force=True)
    assert kept["id"] != first["id"]
    for number in ("one", "two", "three", "four"):
        ops.record("finding", f"iwlwifi note {number}", summary=f"{number} {number}_detail")
    made = ops.record("finding", "iwlwifi firmware", summary="a different matter entirely")
    assert len(made["related_suggestions"]) == 3 and made["id"] not in made["related_suggestions"]


def test_links_are_indexed_both_ways(project):
    one = ops.record("finding", "First thing", summary="alpha")
    two = ops.record("finding", "Second thing", summary="beta", related=[one["id"]])
    three = ops.record("finding", "Third thing", summary="gamma", supersedes=two["id"])
    assert ("related", two["id"]) in ops.show(one["id"])[1]
    assert ("superseded_by", three["id"]) in ops.show(two["id"])[1]
    assert ("supersedes", two["id"]) in ops.show(three["id"])[1]
    assert two["id"] not in [item.entry.id for item in ops.query("thing")]


def test_unverified_entries_run_out_and_gc_removes_them(project, later):
    old = ops.record("attempt", "Old wifi idea", summary="wifi")
    kept = ops.record("attempt", "Checked wifi fact", summary="kernel")
    ops.verify(kept["id"])
    later(22)
    assert [item.entry.id for item in ops.preflight("wifi")] == [kept["id"]]
    assert ops.gc() == {"archived": [old["id"]], "deleted": []}
    path = next(store.personal().root.rglob(f"*{old['id']}.md"))
    assert ops.query("old idea") == [] and path.exists()
    assert ops.gc(purge=True)["deleted"] == [old["id"]]
    assert not path.exists()


def test_the_inbox_never_reaches_preflight(project):
    made = ops.record("inbox", "Maybe a wifi thing")
    ops.verify(made["id"])
    assert ops.preflight("wifi thing") == []
    assert [item.entry.id for item in ops.query("wifi thing")] == [made["id"]]


def test_a_missing_anchor_marks_an_entry_stale(project):
    (project / "app.py").write_text("x")
    made = ops.record("finding", "About the app", anchors=["app.py"])
    assert not ops.show(made["id"])[0].stale
    (project / "app.py").unlink()
    assert ops.show(made["id"])[0].stale


@pytest.mark.parametrize(
    "leak",
    [
        "password=hunter2",
        "see /home/someone/notes",
        "reach it at 100.101.102.103",
        "on box.tail1234.ts.net",
        "ask a@example.org",
    ],
)
def test_private_detail_never_goes_into_a_project(project, leak):
    with pytest.raises(ops.LibError, match="private detail"):
        ops.record("finding", "Shared", summary=leak, scope="project", force=True)
    assert not (project / ".athena").exists()
    assert ops.record("finding", "Private", summary=leak)["scope"] == "personal"


@pytest.mark.parametrize(
    "head",
    [
        b"no frontmatter",
        b"---json\n{\n---\n",
        b'---json\n{"schema": "athena.entry/1", "schema": "x"}\n---\n',
        b"---json\n[1]\n---\n",
        b"\xff",
    ],
)
def test_damaged_files_are_refused(head):
    with pytest.raises(fmt.BadEntry):
        fmt.parse(head)


def test_a_damaged_cache_is_rebuilt(project):
    from athena.domains.library import index

    made = ops.record("finding", "Survives the cache")
    assert ops.query("survives")
    index.database(store.personal()).write_bytes(b"not a database" * 100)
    assert [item.entry.id for item in ops.query("survives")] == [made["id"]]
