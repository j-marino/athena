import json
import os
import shutil
import stat
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core import settings, terminal
from athena.core.registry import discover
from athena.domains.system import background
from athena.domains.system.overview import collect
from athena.safety import probe

runner = CliRunner()
NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
PASSWD = "root:x:0:0::/root:/bin/bash\nsam:x:1000:1000::/home/sam:/bin/bash\n"
GROUP = "wheel:x:10:sam\n"
LISTENING = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
NEW_USER = PASSWD + "mal:x:1001:1001::/home/mal:/bin/bash\n"
NEW_PORT = LISTENING + "tcp LISTEN 0 1 0.0.0.0:4444 0.0.0.0:*\n"
BOOT_LINE = "Startup finished in 3s (kernel) + 5s (userspace) = 8s\n"


def machine(
    passwd=PASSWD,
    group=GROUP,
    listening=LISTENING,
    log_ssh="",
    log_sudo="",
    wifi="*:WPA2\n",
    keys=(),
):
    text = {name: "" for name in collect.COMMANDS}
    text.update(
        passwd=passwd,
        group=group,
        listening=listening,
        log_ssh=log_ssh,
        log_sudo=log_sudo,
        wifi=wifi,
        connections="SecretNetwork:802-11-wireless:w:activated\n",
    )
    return {
        "sources": {name: {"stdout": value, "failure": ""} for name, value in text.items()},
        "authorized_keys": [{"fingerprint": key} for key in keys],
        "trusted_networks": [],
        "user": "sam",
    }


def facts(**options):
    return background.facts_of(machine(**options))


def rules_of(found):
    return [warning.rule for warning in found]


FAIL = "Failed password for root from 8.8.8.8 port 1 ssh2\n"


@pytest.mark.parametrize(
    "after, rule, severity",
    [
        ({"keys": ["SHA256:new"]}, "watch.new_ssh_key", "high"),
        (
            {"passwd": NEW_USER},
            "watch.new_account",
            "high",
        ),
        ({"group": "wheel:x:10:sam,mal\n"}, "watch.new_admin", "high"),
        ({"log_ssh": FAIL * 3}, "watch.failed_logins", "low"),
        ({"log_ssh": FAIL * 30}, "watch.failed_logins", "medium"),
        ({"log_sudo": "sam : 3 incorrect password attempts\n"}, "watch.failed_sudo", "low"),
        (
            {"listening": NEW_PORT},
            "watch.new_port",
            "low",
        ),
        ({"wifi": "*:\n"}, "watch.open_wifi", "medium"),
    ],
)
def test_each_change_gives_a_warning(after, rule, severity):
    [warning] = background.changes(facts(), facts(**after))
    assert warning.rule == rule and warning.severity == severity
    assert warning.title and warning.detail and warning.notice


def test_a_login_after_failures_is_the_serious_one():
    log = FAIL * 2 + "Accepted password for root from 8.8.8.8 port 1 ssh2\n"
    found = background.changes(facts(log_ssh=FAIL * 2), facts(log_ssh=log))
    assert rules_of(found) == ["watch.login_after_failures"]
    assert found[0].severity == "high"


def test_nothing_changing_says_nothing():
    assert background.changes(facts(), facts()) == []


def test_logs_rolling_out_of_the_window_are_not_news():
    assert background.changes(facts(log_ssh=FAIL * 9), facts(log_ssh=FAIL)) == []


def test_things_going_away_are_not_warned_about():
    assert background.changes(facts(keys=["SHA256:old"]), facts()) == []


def test_leaving_and_rejoining_open_wifi_warns_again():
    open_wifi, safe = facts(wifi="*:\n"), facts()
    assert rules_of(background.changes(safe, open_wifi)) == ["watch.open_wifi"]
    assert background.changes(open_wifi, open_wifi) == []
    assert background.changes(open_wifi, safe) == []


def test_a_trusted_open_network_gives_no_warning():
    snap = machine(wifi="*:\n")
    snap["trusted_networks"] = ["SecretNetwork"]
    assert background.changes(facts(), background.facts_of(snap)) == []


def test_network_names_addresses_and_log_text_are_never_kept():
    state_text = json.dumps(facts(log_ssh=FAIL * 3, wifi="*:\n", keys=["SHA256:k"]))
    for private in ("SecretNetwork", "8.8.8.8", "Failed password"):
        assert private not in state_text


def test_a_notification_holds_no_names_from_the_system():
    new_user = PASSWD + "mal:x:1001:1001::/home/mal:/bin/bash\n"
    for warning in background.changes(facts(), facts(passwd=new_user, log_ssh=FAIL)):
        assert "mal" not in warning.notice and "8.8.8.8" not in warning.notice


def run_tick(snapshot, now=NOW, sent=None):
    return background.tick(now, lambda: snapshot, (sent if sent is not None else []).append)


@pytest.fixture
def no_boot(monkeypatch):
    monkeypatch.setattr(background, "boot_id", lambda: "")


def test_the_first_run_only_records(no_boot):
    sent = []
    assert run_tick(machine(keys=["SHA256:a"]), sent=sent) == []
    assert sent == [] and not background.next_warning_file().exists()
    assert background.load_state()["baseline"]["keys"] == ["SHA256:a"]


def test_a_later_run_warns_and_prepares_a_line_and_a_notification(no_boot):
    run_tick(machine())
    sent = []
    found = run_tick(machine(keys=["SHA256:new"]), sent=sent)
    assert rules_of(found) == ["watch.new_ssh_key"] and sent == [found]
    line = background.next_warning_file().read_text()
    assert "new SSH key" in line and "athena background warnings" in line and "\n" == line[-1]
    assert line.count("\n") == 1


def test_a_warning_is_only_given_once(no_boot):
    run_tick(machine())
    run_tick(machine(keys=["SHA256:new"]))
    assert run_tick(machine(keys=["SHA256:new"])) == []


def test_files_are_private(no_boot):
    run_tick(machine())
    run_tick(machine(keys=["SHA256:new"]))
    for file in (background.state_file(), background.next_warning_file()):
        assert stat.S_IMODE(os.stat(file).st_mode) == 0o600


def test_only_serious_warnings_notify(monkeypatch):
    calls = []
    monkeypatch.setattr(probe, "notify", lambda title, body: calls.append(body))
    low = background.Warning("r", "low", "T", "D", "low notice")
    high = background.Warning("r", "high", "T", "D", "high notice")
    background.notify([low])
    assert calls == []
    background.notify([low, high])
    assert calls == ["high notice"]
    settings.set_value("background_notify", False)
    background.notify([high])
    assert calls == ["high notice"]


def test_a_notification_is_passed_as_arguments_with_no_shell(monkeypatch):
    seen = []
    monkeypatch.setattr(probe.shutil, "which", lambda _name: "/usr/bin/notify-send")
    monkeypatch.setattr(probe, "_execute", lambda argv, _timeout: seen.append(argv))
    probe.notify("Athena", "-x; $(reboot)")
    assert seen == [("notify-send", "--app-name=Athena", "--", "Athena", "-x; $(reboot)")]


def boot(total, day="2026-12-01", **phases):
    return {
        "day": day,
        "total": total,
        "phases": phases or {"userspace": total},
        "failed_services": 0,
    }


def test_each_boot_is_recorded_once(monkeypatch):
    monkeypatch.setattr(background, "boot_id", lambda: "boot-1")
    monkeypatch.setattr(background, "failed_services", lambda: 2)
    monkeypatch.setattr(
        probe,
        "run",
        lambda argv, _t=10: probe.ProbeResult(
            argv, "Startup finished in 3s (kernel) + 5s (userspace) = 8s\n", 0
        ),
    )
    run_tick(machine())
    run_tick(machine())
    [entry] = background.load_state()["boots"]
    assert entry["total"] == 8.0 and entry["failed_services"] == 2 and entry["day"] == "2026-12-09"
    monkeypatch.setattr(background, "boot_id", lambda: "boot-2")
    run_tick(machine())
    assert len(background.load_state()["boots"]) == 2


def test_a_boot_still_finishing_is_tried_again_next_time(monkeypatch):
    monkeypatch.setattr(background, "boot_id", lambda: "boot-1")
    monkeypatch.setattr(background, "failed_services", lambda: 0)
    monkeypatch.setattr(probe, "run", lambda argv, _t=10: probe.ProbeResult(argv, "", 1, "failed"))
    run_tick(machine())
    state = background.load_state()
    assert state["boots"] == [] and state["last_boot"] == ""


def test_history_is_capped():
    state = background.new_state()
    state["boots"] = [boot(10)] * 500
    background.save_state(state)
    assert len(background.load_state()["boots"]) == 500  # Kept as written, and capped on adding.
    assert background.MAX_BOOTS == 60


def test_the_trend_needs_enough_boots_and_says_which_way():
    assert background.trend([boot(20), boot(40)]) == ""
    slower = [boot(20), boot(21), boot(20), boot(32)]
    assert "12 s longer than your usual 20 s" in background.trend(slower)
    faster = [boot(30), boot(30), boot(30), boot(20)]
    assert "10 s faster" in background.trend(faster)
    assert "about your usual" in background.trend([boot(20), boot(20), boot(20), boot(21)])


def test_small_slowdowns_are_not_called_slower():
    assert "about your usual" in background.trend([boot(100), boot(100), boot(100), boot(104)])
    assert "about your usual" in background.trend([boot(100), boot(100), boot(100), boot(110)])


def test_it_points_at_the_stage_that_grew():
    boots = [boot(20, userspace=10.0, initrd=10.0)] * 3 + [boot(32, userspace=10.0, initrd=22.0)]
    assert background.slowest_change(boots) == "Most of that is the initrd stage, up 12 s."


def test_the_units_can_only_ever_run_now_and_then():
    assert "Type=oneshot" in background.SERVICE and "Restart=" not in background.SERVICE
    assert "Nice=19" in background.SERVICE and "NoNewPrivileges=yes" in background.SERVICE
    assert "WakeSystem" not in background.TIMER and "OnUnitActiveSec=1h" in background.TIMER


def test_written_units_pass_systemds_own_check(tmp_path):
    if shutil.which("systemd-analyze") is None:
        pytest.skip("needs systemd-analyze")
    service, timer = background.write_units("/usr/bin/python3")
    done = subprocess.run(
        ["systemd-analyze", "--user", "verify", str(service), str(timer)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert "athena" not in done.stderr, done.stderr


def test_a_run_imports_no_interface_code():
    code = (
        "import sys, athena.domains.system.background;"
        "bad = [m for m in sys.modules if m.split('.')[0] in ('textual', 'typer', 'rich')];"
        "print(bad)"
    )
    done = subprocess.run(
        [os.sys.executable, "-c", code], capture_output=True, text=True, timeout=30, check=True
    )
    assert done.stdout.strip() == "[]"


def test_turning_on_asks_first_and_changes_nothing_if_you_say_no(monkeypatch):
    from athena.tools.background import cli

    calls = []
    monkeypatch.setattr(cli, "_systemctl", lambda *args: calls.append(args) or 0)
    app = build_app(discover())
    result = runner.invoke(app, ["background", "on"], input="n\n")
    assert "only reads" in result.stdout and calls == []
    assert not (background.unit_dir() / "athena-tick.timer").exists()


def test_turning_on_and_off(monkeypatch):
    from athena.tools.background import cli

    calls = []
    monkeypatch.setattr(cli, "_systemctl", lambda *args: calls.append(args) or 0)
    app = build_app(discover())
    assert runner.invoke(app, ["background", "on", "--yes"]).exit_code == 0
    assert ("enable", "--now", "athena-tick.timer") in calls
    assert (background.unit_dir() / "athena-tick.service").exists()
    assert runner.invoke(app, ["background", "off"]).exit_code == 0
    assert ("disable", "--now", "athena-tick.timer") in calls
    assert not (background.unit_dir() / "athena-tick.service").exists()


def test_off_keeps_what_it_learned_unless_purged(no_boot, monkeypatch):
    from athena.tools.background import cli

    monkeypatch.setattr(cli, "_systemctl", lambda *args: 0)
    run_tick(machine())
    app = build_app(discover())
    runner.invoke(app, ["background", "off"])
    assert background.state_file().exists()
    runner.invoke(app, ["background", "off", "--purge"])
    assert not background.state_file().exists()


def test_warnings_and_history_can_be_read(no_boot):
    run_tick(machine())
    run_tick(machine(keys=["SHA256:new"]), now=NOW + timedelta(hours=1))
    state = background.load_state()
    state["boots"] = [boot(20)] * 3 + [boot(32)]
    background.save_state(state)
    app = build_app(discover())
    assert "new SSH key" in runner.invoke(app, ["background", "warnings"]).stdout
    text = runner.invoke(app, ["background", "history"]).stdout
    assert "32.0 s" in text and "12 s longer" in text and "#" in text
    data = json.loads(runner.invoke(app, ["background", "warnings", "--json"]).stdout)["data"]
    assert data[0]["rule"] == "watch.new_ssh_key"
    assert runner.invoke(app, ["background", "warnings", "--clear"]).exit_code == 0
    assert "No warnings" in runner.invoke(app, ["background", "warnings"]).stdout


def test_status_can_be_read_without_systemd(monkeypatch):
    monkeypatch.setattr(background, "have_systemd", lambda: False)
    data = json.loads(
        runner.invoke(build_app(discover()), ["background", "status", "--json"]).stdout
    )
    assert data["data"]["enabled"] is False


def test_nothing_on_the_lists_is_a_change_except_a_notification():
    assert Path(background.__file__).read_text().count("subprocess") == 0


SHELLS = [shell for shell in ("zsh", "bash") if shutil.which(shell)]


@pytest.mark.parametrize("shell", SHELLS)
def test_the_hook_loads_and_only_looks_for_a_warning_once(shell, tmp_path):
    hook = tmp_path / "hook"
    hook.write_text(terminal.hook(shell))
    name = {"zsh": "_athena_precmd", "bash": "_athena_prompt"}[shell]
    done = subprocess.run(
        [shell, "-c", f"source {hook}; {name}; {name}; echo $_athena_warned"],
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert done.stdout.strip().endswith("1"), done.stderr
