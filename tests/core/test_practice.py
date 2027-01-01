import json
import re
from pathlib import Path

import pytest

import athena
from athena.contract import Finding, Report
from athena.core import parts, practice

LINKS = [
    {
        "rules": ["ssh.password_login"],
        "levels": ["ssh/first-key", "ssh/config-entry"],
        "why": "Practise switching from passwords to keys.",
    },
    {
        "rules": ["accounts.docker_group", "accounts.libvirt_group"],
        "levels": ["security/groups"],
        "why": "Understand groups that grant root-equivalent access.",
    },
    {
        "rules": ["health.disk_full"],
        "levels": ["linux/disk-check"],
        "why": "Practise diagnosing disk usage.",
    },
    {
        "rules": ["ports.listening"],
        "levels": ["networking/ports"],
        "why": "Practise checking open ports.",
    },
    {
        "rules": ["sec.firewall"],
        "levels": ["security/firewall"],
        "why": "Practise checking firewall rules.",
    },
    {
        "rules": ["health.failed_user"],
        "levels": ["systemd/failed-unit"],
        "why": "Practise reading failed units.",
    },
]
TITLES = {
    "ssh/first-key": "Set up your first SSH key",
    "ssh/config-entry": "Add an SSH config entry",
    "security/groups": "Review privileged groups",
    "linux/disk-check": "Find what fills a disk",
    "networking/ports": "Check open ports",
    "security/firewall": "Inspect firewall rules",
    "systemd/failed-unit": "Inspect failed units",
}


class FakeProvider:
    def __init__(self, solved=(), missing=()):
        self._solved = set(solved)
        self._missing = set(missing)

    def links(self):
        return LINKS

    def level_title(self, level):
        return "" if level in self._missing else TITLES.get(level, "")

    def is_solved(self, level):
        return level in self._solved


@pytest.fixture(autouse=True)
def fake_provider(monkeypatch, tmp_path):
    practice_file = tmp_path / "practice.json"
    practice_file.write_text(json.dumps({"links": LINKS}), encoding="utf-8")
    monkeypatch.setattr(
        parts, "provider", lambda kind: FakeProvider() if kind == "practice" else None
    )
    monkeypatch.setattr(
        parts,
        "data_files",
        lambda name: [practice_file] if name == "practice.json" else [],
    )


def finding(rule, severity="medium", title="Found it"):
    return Finding(rule, "x", "system", severity, "certain", "b", title, "d")


def report(*found):
    return Report("overview", "all", "ok", {}, findings=tuple(found))


def test_every_fake_linked_rule_can_really_be_produced():
    """A rule renamed in the overview must not quietly stop suggesting anything."""
    text = ""
    for root in athena.__path__:
        for file in Path(root, "domains", "system").rglob("*.py"):
            text += file.read_text()
    for link in LINKS:
        for rule in link["rules"]:
            prefix = rule.split(".")[0]
            short = rule.split("_group")[0]
            assert (
                rule in text
                or short in text
                or (prefix == "accounts" and "_group" in rule)
                or (prefix == "health" and "_pressure" in rule)
                or re.search(rf'f"{prefix}\.{{', text)
            ), rule


def test_a_finding_suggests_a_level_that_teaches_the_fix():
    [item] = practice.suggestions(
        report(finding("ssh.password_login", title="SSH accepts passwords"))
    )
    assert item["level"] == "ssh/first-key"
    assert item["command"] == "athena games play ssh/first-key"
    assert item["because"] == "SSH accepts passwords" and item["why"]


def test_information_only_findings_suggest_nothing():
    assert practice.suggestions(report(finding("ssh.reachable", "info"))) == ()


def test_what_you_have_solved_is_skipped(monkeypatch):
    monkeypatch.setattr(parts, "provider", lambda _kind: FakeProvider(solved=("ssh/first-key",)))
    [item] = practice.suggestions(report(finding("ssh.password_login")))
    assert item["level"] == "ssh/config-entry"


def test_the_worst_comes_first_and_the_list_stays_short():
    found = report(
        finding("rec.none", "low"),
        finding("ports.listening", "medium"),
        finding("health.disk_full", "high"),
        finding("sec.firewall", "medium"),
        finding("health.failed_user", "low"),
    )
    items = practice.suggestions(found)
    assert len(items) == practice.MAX_SHOWN
    assert items[0]["rule"] == "health.disk_full"


def test_without_the_games_part_nothing_is_mentioned(monkeypatch):
    monkeypatch.setattr(parts, "provider", lambda _kind: None)
    assert practice.suggestions(report(finding("ssh.password_login"))) == ()


def test_a_renamed_level_is_skipped_not_shown_broken(monkeypatch):
    monkeypatch.setattr(parts, "provider", lambda _kind: FakeProvider(missing=TITLES))
    assert practice.suggestions(report(finding("ssh.password_login"))) == ()


def test_suggestions_appear_in_text_and_json():
    from athena.domains.system.overview.render import text as plain

    found = practice.added_to(report(finding("ssh.password_login")))
    text = plain(found)
    assert "Practise this" in text and "athena games play ssh/first-key" in text
    assert json.loads(found.to_json())["practice"][0]["level"] == "ssh/first-key"


def test_a_stable_report_with_no_suggestions_has_no_extra_field():
    assert "practice" not in report(finding("x.y", "info")).to_dict(stable=True)


def test_one_cause_gives_one_suggestion():
    found = report(finding("accounts.docker_group"), finding("accounts.libvirt_group"))
    assert len(practice.suggestions(found)) == 1


def test_core_never_imports_a_part():
    assert "athena.tools" not in Path(practice.__file__).read_text()
