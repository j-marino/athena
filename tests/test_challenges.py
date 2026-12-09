"""Athena must keep solving the challenges in tests/challenges, and keep showing how."""

import importlib.util
from pathlib import Path

import pytest

from athena.core import recipes, sandbox

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("trial", ROOT / "scripts" / "trial.py")
trial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)


@pytest.fixture
def athenas_recipes(monkeypatch):
    builtin = Path(recipes.__file__).resolve().parent.parent / "parts" / "ctf" / "recipes"
    monkeypatch.setattr(recipes, "BUILTIN_DIR", builtin)
    sandbox.available.cache_clear()


def test_every_challenge_is_solved_and_explained(athenas_recipes):
    results = trial.run(ROOT / "tests" / "challenges")
    failed = [r for r in results if r["result"] not in ("solved", "skipped")]
    assert failed == [], failed
