"""The package backends for pacman, zypper, apk and dnf4, from text shaped like real output.

Every check has a normal case, hostile text, a missing program, unreadable output and a "can't
tell" case. Nothing here reads the machine it runs on.
"""

import json
from pathlib import Path

import pytest

from athena.core import distro
from athena.domains.system import host as system_host
from athena.domains.system import packages
from athena.domains.system.backends import apk, dnf, dnf4, name_for, pacman, zypper
from athena.safety import probe

NOW = "2027-01-02T12:00:00+00:00"
FIXTURES = Path(__file__).parent / "fixtures" / "distros"


def source(stdout="", code=0, failure=""):
    return {"argv": [], "exit_code": code, "failure": failure, "stdout": stdout}


def snapshot(host, **sources):
    base = {name: source() for name in packages.EVERYTHING}
    base.update(sources)
    return {
        "schema": packages.SNAPSHOT_SCHEMA,
        "kind": "packages",
        "collected_at": NOW,
        "cache_updated": NOW,
        "host": host,
        "sources": base,
    }


def host(os_id, managers, like="", **extra):
    return {"os_id": os_id, "os_like": like, "managers": managers, **extra}


ARCH = host("arch", ["pacman"])
SUSE = host("opensuse-tumbleweed", ["zypper"], "opensuse suse")
ALPINE = host("alpine", ["apk"])
RHEL9 = host("almalinux", ["dnf"], "rhel centos fedora")
FEDORA = host("fedora", ["dnf", "dnf5"], os_version="45")


def checks(snap):
    report = packages.report(snap)
    return {c.id: (c.status, c.reason) for c in report.checks}


def rules(snap):
    return {f.rule: f for f in packages.report(snap).findings}


# Which backend reads which system.


@pytest.mark.parametrize(
    ("facts", "expected"),
    [
        (ARCH, "pacman"),
        (SUSE, "zypper"),
        (ALPINE, "apk"),
        (RHEL9, "dnf4"),
        (FEDORA, "dnf"),
        (host("debian", ["apt-get"], "debian"), "apt"),
        (host("ubuntu", ["apt-get"], "debian"), "apt"),
        (host("gentoo", ["emerge"]), ""),
        (host("void", ["xbps-install"]), ""),
        (host("nixos", []), ""),
        (host("fedora", ["rpm-ostree", "dnf"], image_based=True), ""),
        (host("arch", []), ""),  # pacman missing on an Arch system: say so, don't guess dnf.
        ({"os_id": "fedora", "os_version": "45"}, "dnf"),  # snapshots from before `managers`.
    ],
)
def test_the_backend_follows_the_family_and_what_is_installed(facts, expected):
    assert name_for(facts) == expected


@pytest.mark.parametrize(
    ("facts", "command"),
    [
        (host("gentoo", ["emerge"]), "emerge -puDN @world"),
        (host("void", ["xbps-install"]), "xbps-install -un"),
        (host("nixos", []), "nixos-rebuild dry-build"),
        (host("fedora", ["rpm-ostree"], image_based=True), "rpm-ostree upgrade --check"),
    ],
)
def test_systems_nobody_reads_get_the_command_to_run(facts, command):
    report = packages.report(snapshot(facts))
    assert report.exit_code == 5 and report.status == "error"
    assert report.findings == ()
    assert command in report.errors[0]
    assert {c.status for c in report.checks} == {"unsupported"}


def test_an_unknown_system_is_not_guessed_to_be_dnf():
    report = packages.report(snapshot({"os_id": "mystery", "managers": ["dnf"]}))
    assert "sudo dnf" not in " ".join(report.errors) and report.exit_code == 5
    assert "doesn't know" in report.errors[0]


@pytest.fixture
def machine(monkeypatch, tmp_path):
    """A fake machine: nothing the host has is read. Each test adds what it needs."""
    monkeypatch.setattr(system_host, "_os_release", lambda: {"ID": "arch"})
    monkeypatch.setattr(system_host, "_wsl", lambda: False)
    monkeypatch.setattr(system_host.probe, "system_program", lambda name: None)
    monkeypatch.setattr(system_host, "INITS", {"openrc": str(tmp_path / "openrc")})
    monkeypatch.setattr(system_host, "CONTAINER_MARKERS", (tmp_path / "containerenv",))
    monkeypatch.setattr(system_host, "IMAGE_MARKER", tmp_path / "ostree-booted")
    system_host._facts.cache_clear()
    yield tmp_path
    system_host._facts.cache_clear()


def test_the_host_is_read_once_and_each_caller_gets_a_copy(machine):
    first = system_host.describe()
    first["managers"].append("junk")
    assert "junk" not in system_host.describe()["managers"]
    assert {"init", "container", "wsl", "image_based", "managers"} <= first.keys()


def test_the_init_system_is_only_named_when_its_folder_is_there(machine):
    assert system_host.describe()["init"] == "unknown"
    (machine / "openrc").mkdir()
    system_host._facts.cache_clear()
    assert system_host.describe()["init"] == "openrc"


def test_a_container_or_an_image_based_system_is_marked(machine):
    assert not system_host.describe()["container"] and not system_host.describe()["image_based"]
    (machine / "containerenv").write_text("")
    (machine / "ostree-booted").write_text("")
    system_host._facts.cache_clear()
    assert system_host.describe()["container"] and system_host.describe()["image_based"]


def test_a_hint_for_a_manager_gives_its_own_command_only():
    arch = distro.parse("ID=arch")
    void = distro.parse("ID=void")
    assert distro.command("upgrade", "hwdata", arch) == ("sudo", "pacman", "-Syu", "hwdata")
    assert distro.command("install", "usbguard", void) == ()
    assert distro.install_hint("usbguard", void) == "install usbguard with your package manager"
    assert distro.install_hint("dbip", distro.parse("ID=arch"), families=("fedora",)) == (
        "install dbip with your package manager"
    )
    assert distro.install_command("x", distro.parse("ID=alpine")) == "sudo apk add x"


# pacman (Arch).


def test_pacman_without_its_databases_says_it_cannot_tell_not_that_all_is_well():
    lists = source("core extra")
    snap = snapshot(ARCH, lists=lists, upgrades=source("", 1, "failed"))
    assert checks(snap)["updates.upgrades"] == ("failed", "no_package_lists")
    assert "updates.available" not in rules(snap)


def test_pacman_with_every_database_and_no_updates_is_a_real_all_clear():
    snap = snapshot(ARCH, lists=source(""), upgrades=source("", 1))
    assert checks(snap)["updates.upgrades"] == ("ran", "")
    assert "updates.available" not in rules(snap)


def test_pacman_updates_come_with_the_full_upgrade_and_a_partial_upgrade_warning():
    text = "glibc 2.44-1 -> 2.44-2\nsystemd 263-1 -> 263-2\n"
    found = rules(snapshot(ARCH, lists=source(""), upgrades=source(text)))
    assert found["updates.available"].title == "2 updates are available"
    assert found["updates.available"].actions[0].argv == ("sudo", "pacman", "-Syu")
    assert "pacman -Sy on its own" in found["updates.partial"].detail


def test_pacman_never_turns_hostile_package_names_into_a_command():
    text = "evil;rm -rf ~ 1 -> 2\n$(reboot) 1 -> 2\nok-pkg 1 -> 2\n"
    found = rules(snapshot(ARCH, lists=source(""), upgrades=source(text)))
    assert "1 updates are available" in found["updates.available"].title
    assert (
        "ok-pkg" in found["updates.available"].detail
        and "rm" not in found["updates.available"].detail
    )


def test_pacman_held_packages_are_listed_as_held_back_on_purpose():
    conf = "[options]\nIgnorePkg = linux-firmware  nvidia\n[core]\n"
    assert pacman.held(conf) == ["linux-firmware", "nvidia"]
    found = rules(snapshot(ARCH, lists=source(""), held=source("linux-firmware nvidia")))
    assert found["updates.kept_back"].title.startswith("2 packages are held back")


def test_pacman_lock_file_means_a_run_was_stopped_or_is_running():
    found = rules(snapshot(ARCH, lists=source(""), lock=source("1")))
    assert found["packages.broken"].severity == "high"
    assert "stopped partway" in found["packages.broken"].title


def test_pacman_database_check_reports_problems_and_a_clean_one():
    clean = checks(
        snapshot(ARCH, lists=source(""), check=source("No database errors have been found!"))
    )
    assert clean["packages.broken"] == ("ran", "")
    problem = source("dependency 'x' is not satisfied\nerror: database", 1, "failed")
    found = rules(snapshot(ARCH, lists=source(""), check=problem))
    assert found["packages.broken"].severity == "high"


def test_pacman_orphans_and_foreign_packages_are_only_said_when_the_lists_exist():
    orphans = snapshot(
        ARCH, lists=source(""), unneeded=source("old-lib\n"), extras=source("aur-tool\n")
    )
    found = rules(orphans)
    assert found["packages.unneeded"].actions[0].argv == ("sudo", "pacman", "-Rs", "old-lib")
    assert "aur-tool" in found["packages.extras"].detail
    blocked = rules(snapshot(ARCH, lists=source("extra"), extras=source("aur-tool\n")))
    assert "packages.extras" not in blocked and checks(
        snapshot(ARCH, lists=source("extra"), extras=source("aur-tool\n"))
    )["packages.extras"] == ("failed", "no_package_lists")


def test_arch_never_claims_security_updates_are_fine():
    assert checks(snapshot(ARCH, lists=source("")))["updates.security"] == (
        "unsupported",
        "not_marked",
    )


# zypper (openSUSE).

NO_UPDATES = "Loading repository data...\nReading installed packages...\nNo updates found.\n"
EXPIRED = (
    "Loading repository data...\n"
    "Warning: Repository 'Main Update Repository' metadata expired since 2026-10-13 22:33:04 UTC.\n"
    "Reading installed packages...\nNo updates found.\n"
)
UPDATE_TABLE = (
    "Loading repository data...\n"
    "S | Repository          | Name  | Current Version | Available Version | Arch\n"
    "--+---------------------+-------+-----------------+-------------------+-------\n"
    "v | Main Update Repo    | curl  | 8.0-1.1         | 8.0-2.1           | x86_64\n"
)


def test_zypper_expired_repositories_mean_cannot_tell_even_with_no_updates_listed():
    snap = snapshot(SUSE, upgrades=source(EXPIRED), security=source(EXPIRED))
    assert checks(snap)["updates.upgrades"] == ("failed", "expired_data")
    assert checks(snap)["updates.security"] == ("failed", "expired_data")
    assert "updates.no_security" not in rules(snap)
    assert rules(snap)["updates.stale_data"].severity == "medium"


def test_zypper_update_rows_are_listed_with_their_names():
    found = rules(snapshot(SUSE, upgrades=source(UPDATE_TABLE)))
    assert found["updates.available"].title == "1 updates are available"
    assert "curl" in found["updates.available"].detail


def test_zypper_no_updates_from_full_data_is_an_all_clear_with_its_limit():
    snap = snapshot(SUSE, upgrades=source(NO_UPDATES), security=source(NO_UPDATES))
    assert checks(snap)["updates.upgrades"] == ("ran", "")
    assert rules(snap)["updates.no_security"].confidence == "likely"


def test_zypper_security_patches_are_counted_by_severity():
    table = (
        "S | Repository | Name | Severity\n"
        "--+------------+------+---------\n"
        "  | repo-oss   | p1   | critical\n"
        "  | repo-oss   | p2   | important\n"
        "  | repo-oss   | p3   | important\n"
    )
    finding = rules(snapshot(SUSE, security=source(table)))["updates.security"]
    assert finding.title.startswith("3 security updates waiting") and finding.severity == "high"


def test_zypper_text_it_does_not_understand_is_unreadable_not_clean():
    snap = snapshot(SUSE, upgrades=source("Something else entirely\n"))
    assert checks(snap)["updates.upgrades"] == ("failed", "unreadable")


def test_zypper_missing_program_is_unsupported_not_failed():
    missing = source("", None, "missing_program")
    assert checks(snapshot(SUSE, upgrades=missing))["updates.upgrades"] == (
        "unsupported",
        "missing_program",
    )


def test_zypper_permission_denied_is_a_failed_check_not_a_problem_found():
    denied = source("", 4, "permission_denied")
    snap = snapshot(SUSE, upgrades=denied, check=denied)
    assert checks(snap)["updates.upgrades"] == ("failed", "permission_denied")
    assert checks(snap)["packages.broken"] == ("failed", "permission_denied")
    assert "packages.broken" not in rules(snap)


def test_zypper_verify_reports_problems_and_a_clean_run():
    assert rules(
        snapshot(SUSE, check=source("Dependencies of all installed packages are satisfied."))
    )["packages.healthy"]
    broken = "Problem: libfoo1 requires libbar.so\nProblem: x\n"
    assert rules(snapshot(SUSE, check=source(broken)))["packages.broken"].severity == "high"


def test_zypper_locks_and_orphans_are_listed():
    locks = "S | Name | Type\n--+------+-----\n  | vim  | package\n"
    assert rules(snapshot(SUSE, held=source(locks)))["updates.kept_back"].title.startswith("1 ")
    orphans = "S | Repository | Name | Version\n--+---+---+---\n i | (unknown) | gone | 1.0\n"
    assert "packages.extras" in rules(snapshot(SUSE, extras=source(orphans)))


# apk (Alpine).


def test_apk_without_an_index_prints_only_headings_and_must_not_read_as_current():
    index = source("0")
    headings = source("Installed:                                Available:\n")
    snap = snapshot(ALPINE, index=index, upgrades=headings)
    assert checks(snap)["updates.upgrades"] == ("failed", "no_package_lists")
    assert "updates.available" not in rules(snap)


def test_apk_lists_what_it_can_upgrade():
    text = (
        "Installed:                                Available:\n"
        "busybox-1.38.0-r9                       < 1.38.0-r13 \n"
        "musl-1.2.6-r7                           < 1.2.6-r9 \n"
    )
    found = rules(snapshot(ALPINE, index=source("3"), upgrades=source(text)))
    assert found["updates.available"].title == "2 updates are available"
    assert found["updates.available"].actions[0].argv == ("sudo", "apk", "upgrade")


def test_apk_cannot_say_which_updates_are_security_fixes_or_check_dependencies():
    report = packages.report(snapshot(ALPINE, index=source("3"), upgrades=source("")))
    statuses = {c.id: c.status for c in report.checks}
    assert statuses["updates.security"] == "unsupported"
    assert (
        statuses["packages.broken"] == "unsupported"
        and statuses["packages.extras"] == "unsupported"
    )


def test_apk_refresh_is_never_run_by_itself_and_the_index_age_is_read(tmp_path):
    (tmp_path / "APKINDEX.abc.tar.gz").write_text("x")
    assert apk._indexes(tmp_path) and apk.cache_updated(tmp_path).startswith("20")
    assert apk.cache_updated(tmp_path / "missing") == ""


# dnf4 (RHEL 8 and 9).


def test_dnf4_advisories_use_its_own_column_layout():
    text = (
        "ALSA-2026:100686 Important/Sec. curl-minimal-7.76.1-44.el9_9.1.x86_64\n"
        "ALSA-2026:115016 Moderate/Sec. expat-2.5.0-9.el9_9.11.x86_64\n"
        "ALSA-2026:115016 Moderate/Sec. expat-libs-2.5.0.x86_64\n"
    )
    assert dnf4.parse_advisories(text) == {
        "Important": {"ALSA-2026:100686"},
        "Moderate": {"ALSA-2026:115016"},
    }
    assert dnf.parse_advisories(text) == {}  # dnf 5's parser doesn't read dnf 4's layout.


def test_dnf4_security_and_upgrades_are_read_from_its_own_cache():
    text = "ALSA-2026:1 Important/Sec. curl-7.76.1-44.el9.x86_64\n"
    finding = rules(snapshot(RHEL9, security=source(text)))["updates.security"]
    assert finding.severity == "medium" and "1 important" in finding.title


def test_dnf4_is_asked_from_dnf4s_cache_and_from_dnf4s_questions(monkeypatch):
    seen = []

    def fake(argv, timeout):
        seen.append(argv)
        return probe.ProbeResult(argv, "", 0)

    monkeypatch.setattr(probe, "_execute", fake)
    probe.run_dnf("security", v4=True)
    argv = seen[0]
    assert "--setopt=cachedir=/var/cache/dnf" in argv and argv[-3:] == (
        "updateinfo",
        "list",
        "--security",
    )


def test_dnf4_cache_is_never_refreshed(monkeypatch):
    monkeypatch.setattr(probe, "_execute", lambda argv, timeout: probe.ProbeResult(argv, "", 0))
    assert all("makecache" not in " ".join(query) for query in probe.DNF4_QUERIES.values())


# Probe: every question is on a reviewed list, and none refreshes or installs.


def test_package_questions_are_a_reviewed_read_only_list():
    for (manager, _query), argv in probe.PACKAGE_QUERIES.items():
        assert argv[0] == manager
        assert not {
            "-Sy",
            "-Syu",
            "-S",
            "ref",
            "refresh",
            "update",
            "install",
            "add",
            "remove",
            "-y",
            "--noconfirm",
        } & set(argv)
    with pytest.raises(KeyError):
        probe.run_package("pacman", "-Syu")


def test_apk_is_never_allowed_to_fetch_its_index_by_itself():
    assert probe.PACKAGE_QUERIES[("apk", "upgrades")][:2] == ("apk", "--no-network")


# Recorded real output: what each system gave, and that no other manager's name leaks into it.


def _fixtures():
    return sorted(FIXTURES.glob("*.json")) if FIXTURES.is_dir() else []


@pytest.mark.parametrize("path", _fixtures(), ids=lambda p: p.stem)
def test_a_recorded_system_is_judged_without_a_crash_or_another_managers_command(path):
    snap = packages.check_snapshot(json.loads(path.read_text()))
    report = packages.report(snap)
    text = report.to_json(stable=True)
    assert report.status in ("ok", "partial", "error")
    manager = distro.parse(f"ID={snap['host']['os_id']}\nID_LIKE={snap['host'].get('os_like', '')}")
    for other in ("dnf", "apt", "pacman", "zypper", "apk"):
        if other != (manager.manager or "") and not (other == "dnf" and manager.manager == "dnf"):
            assert f"sudo {other} " not in text, f"{path.stem} suggests {other}"


# A program that fails partway may still have printed rows. Those rows are real; only the claim
# that nothing else is waiting is lost.


def test_zypper_rows_printed_before_a_failure_are_still_listed_but_not_called_complete():
    snap = snapshot(SUSE, upgrades=source(UPDATE_TABLE, 6, "failed"))
    found = rules(snap)
    assert found["updates.available"].title == "1 updates are available"
    assert checks(snap)["updates.upgrades"] == ("failed", "failed")


def test_pacman_updates_printed_before_a_failure_are_listed_but_not_called_complete():
    snap = snapshot(
        ARCH, lists=source(""), upgrades=source("systemd 263-1 -> 263-2\n", 2, "failed")
    )
    assert rules(snap)["updates.available"].title == "1 updates are available"
    assert checks(snap)["updates.upgrades"] == ("failed", "failed")


def test_dnf_advisories_printed_before_a_failure_are_still_counted():
    text = "FEDORA-1 security Important a-1-1.fc45.x86_64 2026-12-07\n"
    snap = snapshot(FEDORA, security=source(text, 1, "failed"))
    assert rules(snap)["updates.security"].severity == "medium"
    assert checks(snap)["updates.security"] == ("failed", "failed")
    assert "updates.no_security" not in rules(snap)


def test_a_failure_with_nothing_printed_is_never_an_all_clear():
    for snap in (
        snapshot(SUSE, upgrades=source("", 6, "failed")),
        snapshot(ALPINE, index=source("3"), upgrades=source("", 1, "failed")),
    ):
        assert "updates.no_security" not in rules(snap)
        assert checks(snap)["updates.upgrades"][0] == "failed"


def test_printed_is_empty_for_a_missing_program_and_the_text_otherwise():
    from athena.domains.system.backends import printed

    assert printed(source("x", None, "missing_program")) == ""
    assert printed(source("x", 2, "failed")) == "x"
    assert printed(None) == ""


# What the recorded real systems gave (tests/domains/fixtures/distros, from distro_trial.py).


def _recorded(name):
    path = FIXTURES / f"{name}.json"
    if not path.is_file():
        pytest.skip(f"no recording for {name} yet: run scripts/distro_trial.py --record")
    return packages.report(packages.check_snapshot(json.loads(path.read_text())))


@pytest.mark.parametrize(
    ("name", "titles"),
    [
        ("arch", {"updates.available": "6 updates are available"}),
        ("leap16", {"updates.available": "2 updates are available"}),
        ("tumbleweed", {"updates.no_security": "No security updates are waiting"}),
        ("alpine", {"updates.available": "7 updates are available"}),
        ("alma9", {"updates.available": "33 updates are available"}),
        ("alma8", {"updates.available": "27 updates are available"}),
    ],
)
def test_real_output_gives_the_counts_it_printed(name, titles):
    report = _recorded(name)
    by_rule = {f.rule: f.title for f in report.findings}
    for rule, title in titles.items():
        assert by_rule.get(rule) == title, (name, by_rule)


def test_real_dnf4_advisories_are_counted_by_severity():
    by_rule = {f.rule: f.title for f in _recorded("alma9").findings}
    assert by_rule["updates.security"].startswith("20 security updates waiting: 14 important")


def test_dnf_gets_a_throwaway_index_when_only_root_could_write_it(tmp_path, monkeypatch):
    system = tmp_path / "libdnf5"
    (system / "updates-1/solv").mkdir(parents=True)
    (system / "updates-1/repodata").mkdir()
    (system / "updates-1/solv/updates.solv").write_text("old")
    views = []

    def run(name, v4=False, cache=""):
        if name == "security" and not cache:
            return probe.ProbeResult(("dnf",), failure="permission_denied")
        if cache:
            views.append(cache)
            index = Path(cache, "updates-1/solv/updates.solv")
            index.unlink()  # As dnf does: it puts a new file in place of the old one.
            index.write_text("new")
        return probe.ProbeResult(("dnf",), "answer", 0)

    real = probe.dnf_cache_view
    monkeypatch.setattr(probe, "dnf_cache_view", lambda: real(system))
    monkeypatch.setattr(probe, "run_dnf", run)
    sources = dnf.collect_sources(("security", "upgrades"))
    assert sources["security"]["stdout"] == "answer" and not sources["security"]["failure"]
    assert len(views) == 1 and not Path(views[0]).exists()
    assert (system / "updates-1/solv/updates.solv").read_text() == "old"


def test_packages_held_on_purpose_are_not_counted_as_updates():
    assert pacman._first_words("linux 1 -> 2\nheld 1 -> 2 [ignored]\n") == ["linux"]


def test_an_unrated_opensuse_patch_is_not_called_low():
    text = "Repository | Name | Severity\nrepo | patch-1 | unspecified\n"
    (found,) = zypper._security({"stdout": text, "failure": ""}, True)
    assert "1 unrated" in found.title
