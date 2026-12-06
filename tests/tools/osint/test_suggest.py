import pytest

from athena.tools.osint.profiles import ProfileStore
from athena.tools.osint.suggest import ADD_LINK, LOOKUP, NEW_PROFILE, SHOW_PROFILE, suggest


@pytest.fixture
def store(tmp_path):
    return ProfileStore(tmp_path)


def actions(text, store):
    return [(item.action, item.payload) for item in suggest(text, store)]


def test_saved_name_and_username_open_the_profile(store):
    store.create("Jane Doe", ["janed"])
    assert (SHOW_PROFILE, "jane-doe") in actions("saw JANE DOE today", store)
    assert (SHOW_PROFILE, "jane-doe") in actions("message from janed.", store)


def test_saved_name_only_matches_whole_words(store):
    store.create("Bo", ["jo"])
    assert actions("bought a bottle of jojoba", store) == []


def test_saved_person_is_not_also_guessed_as_a_new_name(store):
    store.create("Jane Doe")
    assert [a for a, _ in actions("Jane Doe", store)] == [SHOW_PROFILE]


def test_handle_fills_in_a_lookup(store):
    assert actions("follow @real_gamer now", store) == [(LOOKUP, "real_gamer")]


def test_email_offers_the_part_before_the_at(store):
    assert actions("mail jane.doe@example.com", store) == [(LOOKUP, "jane.doe")]


def test_email_domain_is_not_a_handle(store):
    assert (LOOKUP, "example.com") not in actions("jane@example.com", store)


def test_link_can_be_added_to_a_profile(store):
    url = "https://github.com/janed"
    assert (ADD_LINK, url) in actions(f"see {url}.", store)


def test_capitalised_words_are_a_low_confidence_guess(store):
    results = suggest("Jane Doe", store)
    assert [item.action for item in results] == [LOOKUP, NEW_PROFILE]
    assert all(item.confidence == "low" for item in results)


@pytest.mark.parametrize(
    "text",
    [
        "jane doe",
        "Jane",
        "Jane Doe went to the shops today",
        "Jane 123",
        "One Two Three Four",
        "hello world",
    ],
)
def test_other_text_is_not_guessed_as_a_name(store, text):
    assert not any(item.confidence == "low" for item in suggest(text, store))


def test_broken_profile_does_not_stop_suggestions(store):
    store.create("Good")
    (store.root / "bad.md").write_text("not a profile")
    assert (SHOW_PROFILE, "good") in actions("Good", store)


def test_suggesting_makes_no_changes_on_disk(store):
    suggest("Jane Doe @handle https://a.test/", store)
    assert not store.root.exists() or list(store.root.iterdir()) == []
