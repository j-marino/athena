import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.contract import Action
from athena.core.registry import discover
from athena.domains.system import boot
from athena.safety import probe

TIME = (
    "Startup finished in 6.072s (firmware) + 3.541s (loader) + 685ms (kernel) + 7.823s (initrd) "
    "+ 5.962s (userspace) = 24.085s\n"
)
CHAIN = """The time when unit became active or started is printed after the "@" character.
graphical.target @5.961s
\u2514\u2500multi-user.target @5.961s
  \u2514\u2500NetworkManager-wait-online.service @1.2s +7.000s
    \u2514\u2500evil$(rm -rf ~).service @1.0s +6.000s
"""
BLAME = json.dumps(
    [
        {"time": 8587057, "unit": "sys-module-fuse.device"},
        {"time": 7000000, "unit": "NetworkManager-wait-online.service"},
        {"time": 6000000, "unit": "evil$(rm -rf ~).service"},
        {"time": 6500000, "unit": "fstrim.service"},
        {"time": 200000, "unit": "quick.service"},
    ]
)
runner = CliRunner()


def snapshot(time=TIME, blame=BLAME, time_failure="", blame_failure="", chain=CHAIN):
    return {
        "schema": boot.SNAPSHOT_SCHEMA,
        "kind": "boot",
        "collected_at": "2026-12-08T12:00:00+00:00",
        "host": {"os_id": "fedora", "os_version": "45", "arch": "x86_64", "init": "systemd"},
        "sources": {
            "time": {
                "argv": list(boot.TIME_COMMAND),
                "exit_code": 0,
                "failure": time_failure,
                "stdout": time,
            },
            "blame": {
                "argv": list(boot.BLAME_COMMAND),
                "exit_code": 0,
                "failure": blame_failure,
                "stdout": blame,
            },
            "chain": {
                "argv": list(boot.CHAIN_COMMAND),
                "exit_code": 0,
                "failure": "",
                "stdout": chain,
            },
        },
    }


def rules(report):
    return [finding.rule for finding in report.ordered_findings()]


def test_durations_are_read_in_any_form():
    assert boot.seconds_of("1min 3.2s") == 63.2
    assert boot.seconds_of("685ms") == 0.685
    assert boot.parse_phases(TIME)["kernel"] == 0.685
    assert list(boot.parse_phases(TIME)) == ["firmware", "loader", "kernel", "initrd", "userspace"]


def test_a_slow_boot_names_the_slowest_stage():
    report = boot.report(snapshot())
    [slow] = [f for f in report.findings if f.rule == "sys.boot.slow_phase"]
    assert "initrd" in slow.title and "7.8 s of 24.1 s" in slow.title
    assert report.status == "ok" and report.exit_code == 0


def test_a_fast_boot_flags_nothing():
    quick = "Startup finished in 1s (kernel) + 2s (initrd) + 3s (userspace) = 6s\n"
    report = boot.report(snapshot(quick, "[]"))
    assert rules(report) == ["sys.boot.total"]


def test_only_units_the_boot_waited_for_are_blamed():
    titles = [f.title for f in boot.report(snapshot()).findings]
    assert any("NetworkManager-wait-online" in title for title in titles)
    assert not any("fuse.device" in title for title in titles)
    assert not any("fstrim" in title for title in titles), "A timer's job isn't a boot delay."
    assert not any("quick.service" in title for title in titles)


def test_a_strange_unit_name_never_reaches_a_command():
    strange = "evil$(rm -rf ~).service"
    [finding] = boot._unit_findings([(strange, 9.0)], {strange})
    assert finding.actions == () and finding.contains_external_text


def test_the_chain_is_read_from_systemds_own_format():
    units = boot.parse_chain(CHAIN)
    assert "NetworkManager-wait-online.service" in units and "multi-user.target" in units
    assert not any("evil" in unit for unit in units)


def test_missing_tools_are_reported_not_guessed():
    missing = snapshot("", "", "missing_program", "missing_program")
    missing["sources"]["chain"]["failure"] = "missing_program"
    report = boot.report(missing)
    assert report.findings == () and report.exit_code == 5 and report.status == "error"
    assert all(check.status == "unsupported" for check in report.checks)


def test_boot_not_finished_is_a_failure_with_a_reason():
    report = boot.report(snapshot("Bootup is not yet finished.\n", "", "failed", "failed"))
    assert report.exit_code == 1 and "may not have finished" in report.errors[0]


def test_one_part_failing_is_partial_and_says_what_was_not_checked():
    report = boot.report(snapshot(blame="", blame_failure="timeout"))
    assert report.status == "partial"
    assert {c.id: c.reason for c in report.checks}["sys.boot.units"] == "timeout"


def test_the_same_problem_keeps_its_id():
    first = boot.report(snapshot()).findings
    later = "Startup finished in 7s (firmware) + 4s (loader) + 9s (initrd) + 5s (userspace) = 25s\n"
    second = boot.report(snapshot(later)).findings
    ids = lambda found: {f.id for f in found if f.rule == "sys.boot.slow_phase"}  # noqa: E731
    assert ids(first) == ids(second)


def test_identical_snapshots_give_identical_bytes_under_any_hash_seed(tmp_path):
    file = tmp_path / "snapshot.json"
    file.write_text(json.dumps(snapshot()))
    outputs = set()
    for seed in ("1", "2", "3"):
        done = subprocess.run(
            [
                sys.executable,
                "-m",
                "athena.cli",
                "system",
                "boot",
                "--json",
                "--stable",
                "--from-snapshot",
                str(file),
            ],
            capture_output=True,
            env={**os.environ, "PYTHONHASHSEED": seed},
            check=True,
        )
        outputs.add(done.stdout)
    assert len(outputs) == 1
    assert "2026-12-08" not in outputs.pop().decode()


def test_only_reading_counts_as_safe_to_run():
    assert Action("a", "A", ("ls",)).safe_to_run
    assert not Action("a", "A", ("rm", "x"), effect="destructive").safe_to_run
    assert not Action("a", "A", ("x",), effect="user_change").safe_to_run
    assert not Action("a", "A", ("x",), needs_root=True).safe_to_run
    assert not Action("a", "A", ("x",), needs_network=True).safe_to_run
    assert not Action("a", "A", ()).safe_to_run


def test_every_action_a_rule_offers_only_reads():
    for finding in boot.report(snapshot()).findings:
        assert finding.detail.strip() and finding.confidence_basis
        for action in finding.actions:
            assert action.safe_to_run


def test_the_probe_refuses_anything_not_on_its_list():
    for argv in (("rm", "-rf", "/"), ("systemd-analyze", "time"), ("sh", "-c", "id")):
        with pytest.raises(probe.NotAllowed):
            probe.run(argv)


def test_the_probe_reports_a_missing_program(monkeypatch):
    monkeypatch.setattr(probe.shutil, "which", lambda name, path=None: None)
    assert probe.run(boot.TIME_COMMAND).failure == "missing_program"


@pytest.mark.parametrize(
    "bad",
    [
        "[]",
        '{"schema": "x"}',
        json.dumps({"schema": boot.SNAPSHOT_SCHEMA, "kind": "boot", "sources": {}}),
    ],
)
def test_a_bad_snapshot_is_refused(tmp_path, bad):
    file = tmp_path / "s.json"
    file.write_text(bad)
    result = runner.invoke(
        build_app(discover()), ["system", "boot", "--json", "--from-snapshot", str(file)]
    )
    assert result.exit_code == 1
    assert json.loads(result.stdout)["status"] == "error"


def test_the_command_line_text_explains_and_stays_clean(tmp_path):
    data = snapshot()
    data["sources"]["blame"]["stdout"] = json.dumps(
        [{"time": 9000000, "unit": "x\x1b[31m.service"}]
    )
    file = tmp_path / "s.json"
    file.write_text(json.dumps(data))
    result = runner.invoke(build_app(discover()), ["system", "boot", "--from-snapshot", str(file)])
    assert result.exit_code == 0
    assert "This boot took 24.1 s" in result.stdout and "\x1b" not in result.stdout
    assert "athena explain boot-phases" in result.stdout


def test_a_snapshot_can_be_saved_and_used_again(tmp_path):
    file = tmp_path / "saved.json"
    app = build_app(discover())
    source = tmp_path / "from.json"
    source.write_text(json.dumps(snapshot()))
    assert (
        runner.invoke(
            app, ["system", "boot", "--from-snapshot", str(source), "--save-snapshot", str(file)]
        ).exit_code
        == 0
    )
    assert json.loads(Path(file).read_text())["kind"] == "boot"


async def test_the_page_shows_the_boot_without_freezing(monkeypatch):
    from textual.widgets import Static

    from athena.core.registry import Discovery
    from athena.tools.system import TOOL
    from athena.tui.app import AthenaApp

    monkeypatch.setattr(boot, "collect", lambda: snapshot())
    app = AthenaApp(Discovery(tools=[TOOL]))
    async with app.run_test(size=(120, 40)) as pilot:
        app.query_one("#system-output", Static)
        for _ in range(40):
            await pilot.pause(0.1)
            shown = "\n".join(strip.text for strip in app.screen._compositor.render_strips())
            if "This boot took" in shown:
                break
        assert "INFO     This boot took 24.1 s" in shown
