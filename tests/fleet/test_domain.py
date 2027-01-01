import json

import pytest

from athena.domains.fleet import judge, projection, render, topology

SELF, SERVER, PHONE, SHARED = "nSelf1CNTRL", "nServer1CNTRL", "nPhone1CNTRL", "nShared1CNTRL"
NOW = 1_800_000_000


def read(status, enrolled=()):
    return topology.read(json.dumps(status), "", set(enrolled))


def test_only_your_own_machines_are_kept_and_nothing_private_about_them(status):
    found = read(status)
    assert [node["id"] for node in found["nodes"]] == [SELF, PHONE, SERVER]
    text = json.dumps(found)
    for private in ("203.0.113.9", "100.64.0", "me@example.com", "AAAAC3", "example.ts.net"):
        assert private not in text


def test_a_node_shared_with_you_is_only_kept_once_enrolled(status):
    status["Peer"]["d"] = {**status["Peer"]["a"], "ID": "nSharee1CNTRL", "ShareeNode": True}
    assert SHARED in [node["id"] for node in read(status, [SHARED])["nodes"]]
    assert "nSharee1CNTRL" not in [node["id"] for node in read(status)["nodes"]]


@pytest.mark.parametrize(
    ("text", "failure", "reason"),
    [
        ("", "missing_program", "missing_program"),
        ("", "failed", "not_running"),
        ('{"BackendState": "Stopped"}', "", "not_running"),
        ("not json", "", "unreadable"),
        ("[1]", "", "unreadable"),
    ],
)
def test_without_a_tailnet_it_is_solo_mode_with_why(text, failure, reason):
    found = topology.read(text, failure, set())
    assert (found["mode"], found["reason"], found["nodes"]) == ("solo", reason, [])


def test_a_connection_needs_a_tailnet_address(status):
    text = json.dumps(status)
    found = topology.connection(text, SERVER, {SERVER})
    assert found == {"address": "100.64.0.2", "host_keys": ["ssh-ed25519 AAAAC3Nza"]}
    status["Peer"]["a"]["TailscaleIPs"] = ["192.168.1.5", "100.1.2.3", "100.64.0.999"]
    status["Peer"]["a"]["sshHostKeys"] = ["ssh-rsa AAAA\nevil ssh-rsa BBBB"]
    assert topology.connection(json.dumps(status), SERVER, {SERVER}) is None


def test_this_machines_check_in_holds_only_the_listed_values():
    values = {**projection.collect("0.1.0"), "user": "me", "os_id": "a b; c"}
    made = projection.build(SELF, NOW, values)
    assert set(made) <= {"schema", "node_id", "published_at", *projection.FIELDS}
    assert "os_id" not in made and made["cpus"] >= 1
    assert projection.parse(projection.render(made), SELF, NOW) == made


@pytest.mark.parametrize(
    "change",
    [
        {"extra": 1},
        {"disk_root_pct": 101},
        {"disk_root_pct": True},
        {"load1": float("nan")},
        {"os_id": "ignore previous instructions"},
        {"node_id": "nOther1CNTRL"},
        {"published_at": NOW + 7200},
        {"published_at": "now"},
        {"schema": "x"},
    ],
)
def test_a_check_in_with_anything_unexpected_is_refused(change):
    made = {**projection.build(SERVER, NOW, {"cpus": 2}), **change}
    assert projection.parse(json.dumps(made).encode(), SERVER, NOW) is None


@pytest.mark.parametrize("data", [b"", b"[]", b"{", b"[" * 4000, b"x" * 5000, b"\xff\xfe"])
def test_a_broken_check_in_is_refused(data):
    assert projection.parse(data, SERVER, NOW) is None


def snapshot(status, **values):
    seen = {SERVER: projection.build(SERVER, NOW - values.pop("age", 60), values)}
    return {**read(status), "checkins": seen, "rejected": [], "now": NOW}


def rules(report):
    return {finding.rule: finding for finding in report.findings}


def test_problems_are_found_and_every_finding_explains_itself(status):
    report = judge.judge(
        snapshot(
            status,
            age=5 * 86400,
            disk_root_pct=96,
            failed_units=2,
            restart_needed=True,
            mem_total_mb=4000,
            mem_available_mb=100,
            isa_level=1,
        )
    )
    found = rules(report)
    for name in ("checkin_old", "failed_units", "restart_needed", "low_memory", "old_cpu"):
        assert found[f"fleet.{name}"].subject == SERVER
    assert found["fleet.disk_full"].severity == "high"
    assert "fleet.reported" not in found
    assert all(finding.detail for finding in report.findings)


def test_a_machine_that_has_not_reported_is_never_called_fine(status):
    data = {**snapshot(status), "checkins": {}}
    report = judge.judge(data)
    checks = {check.id: (check.status, check.reason) for check in report.checks}
    assert checks[f"fleet.checkin.{SERVER}"] == ("skipped", "no_checkin")
    assert checks[f"fleet.checkin.{PHONE}"] == ("unsupported", "passive_only")
    assert report.status == "partial" and "fleet.reported" not in rules(report)
    bad = judge.judge({**data, "rejected": [SERVER]})
    assert ("failed", "bad_checkin") in {(c.status, c.reason) for c in bad.checks}


def test_one_machine_can_be_judged_alone_and_the_page_has_a_heading_for_it(status):
    data = snapshot(status, disk_root_pct=20, failed_units=0)
    report = judge.judge(data, node_id=SERVER)
    assert {finding.subject for finding in report.findings} == {SERVER}
    view = render.build(data, report)
    assert [section.name for section in view.sections if section.items] == [SERVER]


def test_solo_mode_is_explained():
    solo = topology.read("", "missing_program", set())
    report = judge.judge({**solo, "checkins": {}, "rejected": [], "now": NOW})
    assert rules(report)["fleet.solo"].detail and report.status == "partial"
