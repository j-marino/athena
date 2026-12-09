import pytest

from athena.core import recipes


@pytest.fixture(autouse=True)
def isolated_athena_folders(tmp_path_factory, monkeypatch):
    """Tests never see your own recipes, history or progress, and start with no recipes at all."""
    root = tmp_path_factory.mktemp("athena-home")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(root / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(root / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(root / "cache"))
    # The terminal assistant's marker and commands go here, never to your real runtime folder.
    runtime = root / "runtime"
    runtime.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    # Tests never read or change your real shell startup files.
    monkeypatch.setenv("HOME", str(root / "home"))
    monkeypatch.setattr(recipes, "BUILTIN_DIR", root / "builtin-recipes")
    monkeypatch.setattr(recipes, "part_recipe_dirs", lambda: [])
