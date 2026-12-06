import pytest

from athena.tools.osint.settings import (
    DEFAULT_SEARCH_URL,
    Settings,
    SettingsError,
    load_settings,
)
from athena.tools.osint.sites import MANUAL_ONLY


def load(tmp_path, content):
    path = tmp_path / "osint.toml"
    path.write_text(content)
    return load_settings(path)


def test_missing_file_gives_defaults(tmp_path):
    settings = load_settings(tmp_path / "absent.toml")
    assert settings.major_sites == MANUAL_ONLY
    assert settings.search_url == DEFAULT_SEARCH_URL


def test_defaults_include_the_main_platforms():
    links = dict(Settings().major_links("jane"))
    assert links["LinkedIn"] == "https://www.linkedin.com/in/jane"
    assert links["Instagram"] == "https://www.instagram.com/jane/"
    assert links["Facebook"] == "https://www.facebook.com/jane"


def test_custom_sites_replace_the_defaults(tmp_path):
    settings = load(tmp_path, '[major_sites]\nGitHub = "https://github.com/{account}"\n')
    assert dict(settings.major_links("jane")) == {"GitHub": "https://github.com/jane"}


def test_custom_search_engine(tmp_path):
    settings = load(tmp_path, 'search_url = "https://www.google.com/search?q={query}"\n')
    assert "google" in settings.search_url


@pytest.mark.parametrize(
    "content",
    [
        "not toml =",
        'search_url = "https://no-placeholder.test/"\n',
        'search_url = "file:///{query}"\n',
        "search_url = 5\n",
        "[major_sites]\n",
        '[major_sites]\nBad = "https://no-placeholder.test/"\n',
        '[major_sites]\nBad = "javascript:alert({account})"\n',
        'major_sites = "x"\n',
    ],
)
def test_bad_settings_are_reported_not_ignored(tmp_path, content):
    with pytest.raises(SettingsError):
        load(tmp_path, content)
