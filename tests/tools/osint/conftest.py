import pytest

from athena.tools.osint import sites
from athena.tools.osint.sites import SitesError


@pytest.fixture(autouse=True)
def no_real_downloads(monkeypatch):
    """Tests must never reach the internet. Those testing downloads pass their own transport."""

    def refuse(_path, **_kwargs):
        raise SitesError("downloads are off during tests")

    monkeypatch.setattr(sites, "update_sherlock", refuse)
