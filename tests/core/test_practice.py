import json
import re
from pathlib import Path

import athena
from athena.contract import Finding, Report
from athena.core import parts, practice
from athena.tools.games import levels, progress

DATA = parts.installed().get("games").root / "practice.json"
LINKS = json.loads(DATA.read_text())["links"]


def finding(rule, severity="medium", title="Found it"):
    return Finding(rule, "x", "system", severity, "certain", "b", title, "d")


def report(*found):
    return Report("overview", "all", "ok", {}, findings=tuple(found))


def test_every_linked_level_exists():
    for link in LINKS:
        assert link["why"]
        for level in link["levels"]:
            assert levels.get(level), level


def test_every_linked_rule_can_really_be_produced():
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


def test_what_you_have_solved_is_skipped():
    progress.mark_solved("ssh/first-key", 1, 0)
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
    class Provider:
        level_title = staticmethod(lambda _level: "")
        is_solved = staticmethod(lambda _level: False)

    monkeypatch.setattr(parts, "provider", lambda _kind: Provider)
    assert practice.suggestions(report(finding("ssh.password_login"))) == ()


def test_suggestions_appear_in_text_and_json():
    from athena.domains.system.overview.render import lines

    found = practice.added_to(report(finding("ssh.password_login")))
    text = "\n".join(line for _indent, line, _style in lines(found))
    assert "Practise this" in text and "athena games play ssh/first-key" in text
    assert json.loads(found.to_json())["practice"][0]["level"] == "ssh/first-key"


def test_a_stable_report_with_no_suggestions_has_no_extra_field():
    assert "practice" not in report(finding("x.y", "info")).to_dict(stable=True)


def test_one_cause_gives_one_suggestion():
    found = report(finding("accounts.docker_group"), finding("accounts.libvirt_group"))
    assert len(practice.suggestions(found)) == 1


def test_core_never_imports_a_part():
    assert "athena.tools" not in Path(practice.__file__).read_text()
