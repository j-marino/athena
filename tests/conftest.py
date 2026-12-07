import pytest

from athena.core import recipes


@pytest.fixture(autouse=True)
def isolated_athena_folders(tmp_path_factory, monkeypatch):
    """Tests never see your own recipes, history or progress, and start with no recipes at all."""
    root = tmp_path_factory.mktemp("athena-home")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(root / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(root / "data"))
    monkeypatch.setattr(recipes, "BUILTIN_DIR", root / "builtin-recipes")
