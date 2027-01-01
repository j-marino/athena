import json

from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.system import bottlenecks

runner = CliRunner()
DISK_A = "259 0 nvme0n1 1 0 0 0 1 0 0 0 0 1000 0\n259 1 nvme0n1p1 1 0 0 0 1 0 0 0 0 9999 0\n"
DISK_B = "259 0 nvme0n1 1 0 0 0 1 0 0 0 0 3900 0\n259 1 nvme0n1p1 1 0 0 0 1 0 0 0 0 9999 0\n"


def snapshot(cpu="some avg10=0.00 avg60=0.00", memory="full avg10=0.00", io="some avg10=0.00"):
    return {
        "schema": bottlenecks.SNAPSHOT_SCHEMA,
        "kind": "bottlenecks",
        "collected_at": "2026-12-09T12:00:00+00:00",
        "host": {},
        "seconds": 3.0,
        "ticks_per_second": 100,
        "cpus": 8,
        "first": {
            "stat": "cpu  100 0 100 800 0 0 0 0",
            "diskstats": DISK_A,
            "processes": {"1": ["firefox", 100], "2": ["firefox", 50], "3": ["idle", 7]},
        },
        "second": {
            "stat": "cpu  400 0 100 1100 0 0 0 0",
            "diskstats": DISK_A,
            "processes": {"1": ["firefox", 250], "2": ["firefox", 80], "3": ["idle", 7]},
        },
        "pressure": {"cpu": cpu, "memory": memory, "io": io},
    }


def rules(snap):
    return {f.rule: f for f in bottlenecks.report(snap).findings}


def test_cpu_use_is_worked_out_between_readings():
    assert bottlenecks.cpu_busy("cpu 100 0 100 800 0", "cpu 400 0 100 1100 0") == 50.0


def test_bad_counters_give_no_number():
    assert bottlenecks.cpu_busy("", "") is None
    assert bottlenecks.cpu_busy("cpu a b", "cpu c d") is None
    assert bottlenecks.cpu_busy("cpu 1 1 1 1 1", "cpu 1 1 1 1 1") is None


def test_processes_of_one_program_are_added_up():
    assert bottlenecks.top_programs(snapshot()) == [("firefox", 60.0)]


def test_only_whole_disks_count():
    busy = bottlenecks.disks_busy(DISK_A, DISK_B, 3.0)
    assert busy == {"nvme0n1": 96.7}


def test_being_busy_is_not_called_a_problem_if_nothing_waits():
    rule = rules(snapshot())
    assert (
        rule["bottleneck.none"].severity == "info"
        and "firefox 60%" in rule["bottleneck.cpu_use"].detail
    )


def test_waiting_is_what_makes_it_a_bottleneck():
    rule = rules(snapshot(cpu="some avg10=75.00"))
    assert rule["bottleneck.cpu"].severity == "high" and "bottleneck.none" not in rule
    assert rules(snapshot(memory="full avg10=8.00"))["bottleneck.memory"].severity == "medium"
    assert rules(snapshot(io="some avg10=25.00"))["bottleneck.io"].severity == "medium"


def test_a_busy_disk_matters_more_if_things_wait_for_it():
    snap = snapshot()
    snap["second"]["diskstats"] = DISK_B
    assert rules(snap)["bottleneck.disk_busy"].severity == "low"
    snap["pressure"]["io"] = "some avg10=30.00"
    assert rules(snap)["bottleneck.disk_busy"].severity == "medium"


def test_what_could_not_be_read_is_said():
    snap = snapshot(cpu="", memory="", io="")
    snap["first"]["stat"] = ""
    report = bottlenecks.report(snap)
    assert report.status == "partial"
    # Nothing was measured, so nothing can be said to be fine.
    assert not any(f.rule == "bottleneck.none" for f in report.findings)
    assert {c.id: c.reason for c in report.checks}[
        "bottleneck.pressure_cpu"
    ] == "not_in_this_kernel"


def test_the_quiet_finding_admits_its_limit():
    assert "comes and goes" in rules(snapshot())["bottleneck.none"].confidence_basis


def test_a_real_measurement_works_without_waiting():
    snap = bottlenecks.collect(1, sleep=lambda _seconds: None)
    report = bottlenecks.report(json.loads(json.dumps(snap)))
    assert (
        any(f.rule == "bottleneck.cpu_use" for f in report.findings) or report.status == "partial"
    )


def test_the_window_stays_within_limits():
    waits = []
    bottlenecks.collect(9999, sleep=waits.append)
    assert waits == [bottlenecks.MAX_WINDOW]


def test_the_same_snapshot_gives_the_same_bytes():
    first = bottlenecks.report(snapshot()).to_json(stable=True)
    assert first == bottlenecks.report(json.loads(json.dumps(snapshot()))).to_json(stable=True)


def test_the_command_runs_from_a_snapshot(tmp_path):
    file = tmp_path / "s.json"
    file.write_text(json.dumps(snapshot(cpu="some avg10=75.00")))
    app = build_app(discover())
    result = runner.invoke(app, ["system", "bottlenecks", "--from-snapshot", str(file)])
    assert result.exit_code == 0 and "CPU is holding things up" in result.stdout
    data = runner.invoke(app, ["system", "bottlenecks", "--json", "--from-snapshot", str(file)])
    assert json.loads(data.stdout)["command"]["name"] == "bottlenecks"


def test_a_bad_snapshot_is_refused(tmp_path):
    file = tmp_path / "s.json"
    file.write_text("{}")
    result = runner.invoke(
        build_app(discover()), ["system", "bottlenecks", "--json", "--from-snapshot", str(file)]
    )
    assert result.exit_code == 1 and json.loads(result.stdout)["status"] == "error"
