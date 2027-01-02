import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.system import packages
from athena.safety import probe

runner = CliRunner()
NOW = "2026-12-09T12:00:00+00:00"
ADVISORIES = """\
Name                   Type     Severity          Package              Issued
FEDORA-2026-1 security Moderate               kernel-7.3.8-300.fc45.x86_64 2026-12-07 01:02:30
FEDORA-2026-1 security Moderate          kernel-core-7.3.8-300.fc45.x86_64 2026-12-07 01:02:30
FEDORA-2026-2 security Important          openssl-3-1.fc45.x86_64 2026-12-07 01:02:30
"""
UPGRADES = """\
curl.x86_64                    8.0-1.fc45     updates
Obsoleting packages
postgresql.x86_64              18.3-12.fc45   fedora
    postgresql18.x86_64        18.7-1PGDG.f45 pgdg18
"""


def source(stdout="", code=0, failure=""):
    return {"argv": [], "exit_code": code, "failure": failure, "stdout": stdout}


def snapshot(**sources):
    base = {name: source() for name in packages.EVERYTHING}
    base.update(sources)
    return {
        "schema": packages.SNAPSHOT_SCHEMA,
        "kind": "packages",
        "collected_at": NOW,
        "cache_updated": NOW,
        "host": {"os_id": "fedora", "os_version": "45"},
        "sources": base,
    }


def by_rule(snap):
    return {f.rule: f for f in packages.report(snap).findings}


def test_security_updates_count_advisories_not_packages():
    finding = by_rule(snapshot(security=source(ADVISORIES)))["updates.security"]
    assert finding.title.startswith("2 security updates waiting")
    assert "1 important" in finding.title and finding.severity == "medium"


def test_critical_updates_are_the_most_urgent():
    text = "F-1 security Critical a-1-1.x86_64 2026-12-07 01:02:30\n"
    assert by_rule(snapshot(security=source(text)))["updates.security"].severity == "high"


def test_moderate_updates_do_not_shout():
    text = "F-1 security Moderate a-1-1.x86_64 2026-12-07 01:02:30\n"
    assert by_rule(snapshot(security=source(text)))["updates.security"].severity == "low"


def test_no_advisories_is_stated_with_its_limit():
    finding = by_rule(snapshot())["updates.no_security"]
    assert finding.confidence == "likely" and "last refreshed" in finding.detail


def test_applying_updates_is_only_ever_offered():
    finding = by_rule(snapshot(security=source(ADVISORIES)))["updates.security"]
    [action] = finding.actions
    assert action.needs_root and action.needs_network and not action.safe_to_run
    assert action.undo == ("sudo", "dnf", "history", "undo", "last")
    assert "--assumeyes" not in action.argv and "-y" not in action.argv


def test_upgrades_and_replacements_are_told_apart():
    rule = by_rule(snapshot(upgrades=source(UPGRADES, 100, "failed")))
    assert rule["updates.available"].title == "1 updates are available"
    assert "postgresql.x86_64" in rule["updates.replaced"].detail
    assert "postgresql18" not in rule["updates.replaced"].detail


def test_exit_100_means_updates_exist_and_is_not_a_failure():
    report = packages.report(snapshot(upgrades=source(UPGRADES, 100, "failed")))
    assert {c.id: c.status for c in report.checks}["updates.upgrades"] == "ran"


def test_another_exit_code_from_upgrades_is_a_failure():
    report = packages.report(snapshot(upgrades=source("", 1, "failed")))
    assert {c.id: c.status for c in report.checks}["updates.upgrades"] == "failed"
    assert report.status == "partial"


def test_old_repository_data_is_mentioned():
    snap = snapshot()
    snap["cache_updated"] = "2026-11-01T00:00:00+00:00"
    assert "38 days old" in by_rule(snap)["updates.stale_data"].title


def test_unneeded_packages_are_never_called_safe_to_remove():
    finding = by_rule(snapshot(unneeded=source("boost-0:1.90.0-13.fc45.x86_64\n")))[
        "packages.unneeded"
    ]
    assert finding.confidence == "possible" and "boost" in finding.detail
    assert "--assumeyes" not in finding.actions[0].argv


def test_leftovers_from_older_fedora_versions_are_noticed():
    text = "pcre-0:8.45-1.fc43.9.x86_64\ntemurin-21-jdk-0:21.0.13.1.0.2-0.x86_64\n"
    finding = by_rule(snapshot(extras=source(text)))["packages.extras"]
    assert finding.severity == "low" and "1 are left over" in finding.detail
    assert "pcre" in finding.detail


def test_a_third_party_package_alone_is_only_information():
    text = "temurin-21-jdk-0:21.0.13.1.0.2-0.x86_64\n"
    assert by_rule(snapshot(extras=source(text)))["packages.extras"].severity == "info"


def test_duplicates_need_attention():
    assert by_rule(snapshot(duplicates=source("a-1-1\na-1-2\n")))[
        "packages.duplicates"
    ].severity == ("medium")


def test_the_slow_check_only_runs_if_asked_and_says_so():
    report = packages.report(snapshot())
    assert {c.id: c.reason for c in report.checks}["packages.broken"] == "slow_add_deep"
    assert report.status == "ok"


def test_the_slow_check_finds_broken_and_healthy():
    assert "packages.healthy" in by_rule(snapshot(check=source()))
    broken = source("x-1-1.x86_64 has missing requires of y\n", 1, "failed")
    assert by_rule(snapshot(check=broken))["packages.broken"].severity == "high"


def test_no_cache_is_a_failure_not_a_clean_result():
    snap = snapshot(security=source("", 1, "failed"), upgrades=source("", 1, "failed"))
    rule = by_rule(snap)
    assert "updates.no_security" not in rule
    assert packages.report(snap).status == "partial"


def test_without_dnf_it_says_it_is_not_supported():
    missing = source("", None, "missing_program")
    snap = snapshot(**dict.fromkeys(packages.EVERYTHING, missing))
    report = packages.report(snap)
    assert report.findings == () and report.exit_code == 5 and report.status == "error"
    assert "isn't installed or can't run" in report.errors[0]


def test_dnf_is_only_asked_from_its_cache_and_leaves_your_logs_alone(monkeypatch):
    seen = []

    def fake(argv, timeout):
        seen.append(argv)
        assert Path(argv[4].rsplit("=", 1)[1]).is_dir(), "A real private folder for its log."
        return probe.ProbeResult(argv, "", 0)

    monkeypatch.setattr(probe, "_execute", fake)
    result = probe.run_dnf("extras")
    [argv] = seen
    assert argv[:2] == ("dnf", "-C") and argv[4].startswith("--setopt=logdir=")
    assert not Path(argv[4].rsplit("=", 1)[1]).exists(), "It's thrown away afterwards."
    assert "(temporary)" in " ".join(result.argv), "A report shouldn't vary because of it."


def test_only_listed_questions_can_be_asked_of_dnf():
    with pytest.raises(KeyError):
        probe.run_dnf("upgrade -y")
    for query in probe.DNF_QUERIES.values():
        assert query[0] in ("advisory", "check-upgrade", "repoquery", "check")
        assert not {"install", "remove", "upgrade", "-y", "--assumeyes"} & set(query)


def test_the_right_query_is_used_so_an_installed_kernel_is_not_a_false_alarm():
    assert "--updates" in probe.DNF_QUERIES["security"]
    assert "--available" not in probe.DNF_QUERIES["security"]


def test_identical_snapshots_give_identical_bytes():
    snap = snapshot(security=source(ADVISORIES), extras=source("pcre-0:8.45-1.fc43.x86_64\n"))
    first = packages.report(snap).to_json(stable=True)
    assert first == packages.report(json.loads(json.dumps(snap))).to_json(stable=True)
    assert NOW not in first


def test_every_finding_explains_itself():
    snap = snapshot(
        security=source(ADVISORIES),
        upgrades=source(UPGRADES, 100, "failed"),
        unneeded=source("a-1-1\n"),
        extras=source("b-1-1.fc40\n"),
        duplicates=source("c-1-1\n"),
    )
    for finding in packages.report(snap).findings:
        assert finding.detail and finding.confidence_basis and finding.lessons == ("packages",)


def run_cli(tmp_path, *arguments, snap=None):
    file = tmp_path / "s.json"
    file.write_text(json.dumps(snap or snapshot(security=source(ADVISORIES))))
    return runner.invoke(
        build_app(discover()), ["packages", *arguments, "--from-snapshot", str(file)]
    )


def test_the_command_shows_findings_commands_and_what_was_not_checked(tmp_path):
    result = run_cli(tmp_path)
    assert result.exit_code == 0
    assert (
        "security updates waiting" in result.stdout
        and "sudo dnf upgrade --security" in result.stdout
    )
    assert "only updates that fix security problems" in result.stdout
    assert "--deep" in result.stdout


def test_the_command_uses_the_report_layout_and_never_shows_a_check_id(tmp_path):
    printed = run_cli(tmp_path).stdout
    assert printed.startswith("Packages: ") and "== Updates " in printed
    assert "UNKNOWN  Whether any package has broken dependencies" in printed
    assert "packages.broken" not in printed and "slow_add_deep" not in printed
    assert printed.isascii()


def test_the_command_gives_json(tmp_path):
    data = json.loads(run_cli(tmp_path, "--json", "--stable").stdout)
    assert data["schema"].startswith("athena.report") and data["command"]["tool"] == "packages"


def test_a_bad_snapshot_is_refused(tmp_path):
    file = tmp_path / "bad.json"
    file.write_text("{}")
    result = runner.invoke(
        build_app(discover()), ["packages", "--json", "--from-snapshot", str(file)]
    )
    assert result.exit_code == 1 and json.loads(result.stdout)["status"] == "error"


def test_the_overview_includes_security_updates():
    from athena.domains.system.overview import collect, rules

    base = {
        name: {"argv": [], "exit_code": 0, "failure": "", "stdout": ""} for name in collect.COMMANDS
    }
    snap = {
        "collected_at": NOW,
        "host": {"os_id": "fedora", "os_version": "45"},
        "sources": base,
        "files": {},
        "packages": {
            "cache_updated": NOW,
            "sources": {"security": source(ADVISORIES), "upgrades": source()},
        },
    }
    assert "updates.security" in {f.rule for f in rules.report(snap, ("updates",)).findings}
