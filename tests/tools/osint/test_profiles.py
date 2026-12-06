import stat

import pytest

from athena.tools.osint.profiles import (
    CONFIRMED,
    UNVERIFIED,
    ProfileError,
    ProfileStore,
    parse_profile,
    render_profile,
    slugify,
)


@pytest.fixture
def store(tmp_path):
    return ProfileStore(tmp_path / "profiles")


def test_create_and_read_back(store):
    created = store.create("Jane Doe", ["janed"], ["works at microsoft"], "Met at a CTF.")
    loaded = store.get(created.slug)
    assert loaded.slug == "jane-doe"
    assert loaded.name == "Jane Doe"
    assert loaded.usernames == ["janed"]
    assert loaded.clues == ["works at microsoft"]
    assert loaded.notes == "Met at a CTF."


def test_nothing_is_created_on_disk_just_by_reading(store):
    assert store.load_all() == ([], {})
    assert not store.root.exists()


def test_files_are_private(store):
    profile = store.create("Jane")
    assert stat.S_IMODE(store.root.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.path_for(profile.slug).stat().st_mode) == 0o600


def test_saving_keeps_files_private_and_leaves_no_temporary_files(store):
    profile = store.create("Jane")
    store.add_link(profile.slug, "https://a.test/")
    assert stat.S_IMODE(store.path_for(profile.slug).stat().st_mode) == 0o600
    assert [path.name for path in store.root.iterdir()] == ["jane.md"]


def test_same_name_gets_its_own_file(store):
    assert store.create("Jane Doe").slug == "jane-doe"
    assert store.create("Jane Doe").slug == "jane-doe-2"
    assert store.create("JANE  DOE").slug == "jane-doe-3"


@pytest.mark.parametrize(
    ("name", "slug"),
    [
        ("Zoë O\u2019Brien", "zoe-obrien"),
        ("../../etc/passwd", "etc-passwd"),
        ("王芳", "person"),
        ("...", "person"),
    ],
)
def test_slugs_are_always_safe(name, slug):
    assert slugify(name) == slug


@pytest.mark.parametrize("name", ["", "   ", "\x1b\x1b", "x" * 201])
def test_unusable_names_are_refused(store, name):
    with pytest.raises(ProfileError):
        store.create(name)


def test_terminal_escapes_are_removed_from_names(store):
    assert "\x1b" not in store.create("Evil\x1b[2JName").name


@pytest.mark.parametrize("reference", ["../x", "a/b", "A", "", ".hidden", "a b", "a..b", "-a"])
def test_references_cannot_leave_the_folder(store, reference):
    with pytest.raises(ProfileError):
        store.path_for(reference)


def test_hand_edits_survive_a_save(store):
    path = store.path_for(store.create("Jane").slug)
    path.write_text(
        "---\nname: Jane\ncustom_field: keep me\nusernames: [janed]\n---\n"
        "# Heading\n\nHand-written notes.\n"
    )
    store.add_link("jane", "https://a.test/")
    loaded = store.get("jane")
    assert loaded.extra == {"custom_field": "keep me"}
    assert loaded.usernames == ["janed"]
    assert loaded.notes == "# Heading\n\nHand-written notes."
    assert "custom_field: keep me" in path.read_text()


def test_round_trip_keeps_awkward_text(store):
    profile = store.create('Jane: "the" #1', ["a"], ["has: colon"], "---\nnotes with dashes\n---")
    store.add_link(profile.slug, "https://a.test/?a=1&b=2#c")
    loaded = store.get(profile.slug)
    assert loaded.name == 'Jane: "the" #1'
    assert loaded.clues == ["has: colon"]
    assert loaded.notes == "---\nnotes with dashes\n---"
    assert loaded.links[0].url == "https://a.test/?a=1&b=2#c"


@pytest.mark.parametrize(
    "text",
    [
        "no header",
        "---\nname: [unclosed\n---\n",
        "---\nusernames: [a]\n---\n",
        "---\nname: 5\n---\n",
        "---\nname: J\nlinks: nope\n---\n",
        "---\nname: J\nlinks:\n  - status: confirmed\n---\n",
        "---\nname: J\nusernames: nope\n---\n",
        "---\n- a\n---\n",
    ],
)
def test_malformed_files_are_rejected(text):
    with pytest.raises(ProfileError):
        parse_profile("x", text)


def test_malformed_file_is_reported_and_left_untouched(store):
    store.create("Good")
    bad = store.root / "bad.md"
    bad.write_text("not a profile")
    profiles, errors = store.load_all()
    assert [p.name for p in profiles] == ["Good"]
    assert list(errors) == ["bad"]
    assert bad.read_text() == "not a profile"


def test_yaml_cannot_run_code(store):
    store.root.mkdir(parents=True)
    bad = store.root / "evil.md"
    bad.write_text('---\nname: !!python/object/apply:os.system ["true"]\n---\n')
    _profiles, errors = store.load_all()
    assert "evil" in errors


def test_hand_added_plain_link_and_dates_are_understood():
    profile = parse_profile(
        "x",
        "---\nname: J\nlinks:\n  - https://a.test/\n  - url: https://b.test/\n"
        "    status: confirmed\n    added: 2026-12-06\n---\n",
    )
    assert profile.links[0].status == UNVERIFIED
    assert profile.links[1].status == CONFIRMED
    assert profile.links[1].added == "2026-12-06"
    assert "2026-12-06" in render_profile(profile)


def test_links_start_unverified_and_can_be_confirmed(store):
    slug = store.create("Jane").slug
    assert store.add_link(slug, "https://a.test/", source="lookup").links[0].status == UNVERIFIED
    assert store.set_link_status(slug, "https://a.test/", CONFIRMED).links[0].status == CONFIRMED
    assert store.get(slug).links[0].source == "lookup"


def test_duplicate_link_is_not_added_twice(store):
    slug = store.create("Jane").slug
    store.add_link(slug, "https://a.test/")
    assert len(store.add_link(slug, "https://a.test/").links) == 1


def test_remove_link(store):
    slug = store.create("Jane").slug
    store.add_link(slug, "https://a.test/")
    assert store.remove_link(slug, "https://a.test/").links == []


@pytest.mark.parametrize("url", ["javascript:alert(1)", "file:///etc/passwd", "a.test", "https://"])
def test_only_web_links_are_accepted(store, url):
    slug = store.create("Jane").slug
    with pytest.raises(ProfileError, match="http"):
        store.add_link(slug, url)


def test_add_details_skips_duplicates(store):
    slug = store.create("Jane", ["a"], ["x"]).slug
    profile = store.add_details(slug, ["a", "b"], ["x", "y"])
    assert profile.usernames == ["a", "b"]
    assert profile.clues == ["x", "y"]


def test_search_needs_every_word_across_any_field(store):
    jane = store.create("Jane Doe", ["janed"], ["works at microsoft"], "plays chess")
    store.add_link(jane.slug, "https://github.com/janed")
    store.create("Bob", ["bobby"])
    names = lambda query: [p.name for p in store.search(query)]  # noqa: E731
    assert names("MICROSOFT chess") == ["Jane Doe"]
    assert names("github") == ["Jane Doe"]
    assert names("bobby") == ["Bob"]
    assert names("microsoft bobby") == []
    assert names("") == ["Bob", "Jane Doe"]


def test_delete_missing_profile(store):
    with pytest.raises(ProfileError, match="no profile"):
        store.delete("nobody")
