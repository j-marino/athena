"""The public lookup (phase R5): fixed hosts, checked answers, and asked for every time.

Nothing here reaches the network. Requests go to `httpx.MockTransport`, and an autouse fixture
makes any real connection or DNS lookup fail the test.
"""

import json
import socket
import threading

import httpx
import pytest
from typer.testing import CliRunner

from athena.cli import build_app
from athena.core.registry import discover
from athena.domains.recon import public as judging
from athena.domains.recon import report
from athena.tools.recon import cli_public
from athena.tools.recon import public as network

runner = CliRunner()
V4, V6 = "203.0.113.7", "2001:db8:0:1::7"
ISP = "EXAMPLE-ISP Example Broadband Ltd"
VPN = "M247 M247 Europe SRL"


class NetworkUsed(AssertionError):
    pass


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Any real connection or name lookup fails the test, so nothing can slip out."""
    real_connect = socket.socket.connect

    def connect(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            raise NetworkUsed(f"a real connection to {address}")
        return real_connect(self, address)

    def refuse(*args, **kwargs):
        raise NetworkUsed("a real DNS lookup")

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "getnameinfo", refuse)
    monkeypatch.setattr(network, "_transport", lambda family: pytest.fail("a real transport"))


def ripe(address: str, holder: str = ISP, seen: list | None = None, **override):
    """A stand-in for stat.ripe.net. `override` replaces one data call's response."""
    prefix = "203.0.113.0/24" if ":" not in address else "2001:db8::/32"

    def handle(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        call = request.url.path.removeprefix("/data/").removesuffix("/data.json")
        if call in override:
            answer = override[call]
            return answer(request) if callable(answer) else answer
        data = {
            "whats-my-ip": {"ip": address},
            "network-info": {"asns": ["64500"], "prefix": prefix},
            "prefix-overview": {
                "announced": True,
                "asns": [{"asn": 64500, "holder": holder}],
                "block": {"desc": "Documentation block"},
            },
        }[call]
        return httpx.Response(
            200,
            json={"status": "ok", "data": data},
            headers={"set-cookie": "tracker=1; Path=/"},
        )

    return httpx.MockTransport(handle)


def no_reverse(address):
    return {"status": "none"}


def fetch(v4=None, v6=None, reverse=no_reverse):
    return network.lookup({"ipv4": v4 or ripe(V4), "ipv6": v6 or ripe(V6)}, reverse)


def judged(fetched, links=None):
    data = {
        "looked_up": True,
        "lookup": fetched,
        "links": links or {"ok": True, "failure": "", "stdout": "[]"},
    }
    return judging.judge(data)


def statuses(checks):
    return {check.id: check.status for check in checks}


def links(*interfaces):
    return {"ok": True, "failure": "", "stdout": json.dumps(list(interfaces))}


WG = {
    "ifname": "wg0",
    "flags": ["POINTOPOINT", "UP", "LOWER_UP"],
    "linkinfo": {"info_kind": "wireguard"},
}


# The network code.


def test_a_lookup_asks_only_stat_ripe_net_and_sends_only_what_it_needs():
    seen: list[httpx.Request] = []
    fetched = fetch(ripe(V4, seen=seen), ripe(V6, seen=seen))
    assert fetched["families"]["ipv4"]["address"] == V4
    assert fetched["families"]["ipv6"]["address"] == V6
    assert fetched["families"]["ipv4"]["owner"]["asns"] == [{"asn": 64500, "holder": ISP}]
    assert len(seen) == 6 and len(fetched["sent"]) == 6
    for request in seen:
        assert request.url.scheme == "https" and request.url.host == "stat.ripe.net"
        assert request.method == "GET" and not request.content
        assert request.url.params["sourceapp"] == "athena"
        assert set(request.url.params) <= {"sourceapp", "resource"}
        assert request.headers["user-agent"] == "athena"
        assert "cookie" not in request.headers and "authorization" not in request.headers
    resources = {request.url.params.get("resource") for request in seen}
    assert resources == {None, V4, V6, "203.0.113.0/24", "2001:db8::/32"}


@pytest.mark.parametrize(
    "url",
    [
        "http://stat.ripe.net/data/x",
        "https://stat.ripe.net:8443/data/x",
        "https://user:pw@stat.ripe.net/data/x",
        "https://stat.ripe.net.example.com/",
        "https://example.com/",
        "ftp://stat.ripe.net/",
        "not a url",
    ],
)
def test_only_https_to_the_fixed_host_is_allowed(url):
    assert not network.allowed(url)


def test_the_fixed_host_is_allowed():
    assert network.allowed("https://stat.ripe.net/data/whats-my-ip/data.json?sourceapp=athena")
    assert network.allowed("https://STAT.RIPE.NET/")


def test_every_request_is_checked_even_one_built_by_hand():
    seen = []
    with network.client(httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200))) as c:
        with pytest.raises(network.Refused):
            c.get("https://example.com/")
    assert seen == []


@pytest.mark.parametrize(
    "location", ["https://evil.example/data.json", "http://stat.ripe.net/data/x", "//evil.example/"]
)
def test_a_redirect_anywhere_else_is_refused_before_it_is_sent(location):
    seen: list[httpx.Request] = []
    moved = httpx.Response(302, headers={"location": location})
    fetched = fetch(ripe(V4, seen=seen, **{"whats-my-ip": moved}), ripe(V6, seen=seen))
    ipv4 = fetched["families"]["ipv4"]
    assert ipv4["status"] == "failed" and "didn't contact" in ipv4["reason"]
    assert all(request.url.host == "stat.ripe.net" for request in seen)
    assert all(request.url.scheme == "https" for request in seen)
    findings, checks = judged(fetched)
    assert statuses(checks)["recon.public.ipv4"] == "failed"
    assert not any(f.subject == "ipv4" for f in findings)


def test_a_redirect_on_the_same_host_is_followed():
    def moved(request):
        if request.url.params.get("again"):
            return httpx.Response(200, json={"data": {"ip": V4}})
        return httpx.Response(301, headers={"location": "/data/whats-my-ip/data.json?again=1"})

    fetched = fetch(ripe(V4, **{"whats-my-ip": moved}))
    assert fetched["families"]["ipv4"]["address"] == V4


def test_endless_redirects_stop():
    loop = httpx.Response(
        302, headers={"location": "https://stat.ripe.net/data/whats-my-ip/data.json"}
    )
    fetched = fetch(ripe(V4, **{"whats-my-ip": loop}))
    assert "redirected more than" in fetched["families"]["ipv4"]["reason"]


@pytest.mark.parametrize(
    ("answer", "words"),
    [
        (httpx.Response(200, content=b"{" + b" " * (network.MAX_BYTES + 10)), "larger than"),
        (httpx.Response(200, content=b"<html>not json</html>"), "wasn't the JSON"),
        (httpx.Response(200, content=b"\xff\xfe\x00"), "wasn't the JSON"),
        (httpx.Response(200, json=["a", "list"]), "shape"),
        (httpx.Response(200, json={"data": "text"}), "shape"),
        (httpx.Response(200, json={"status": "error", "data": {}}), "didn't work"),
        (httpx.Response(200, json={"data": {"ip": "not an address"}}), "valid address"),
        (httpx.Response(200, json={"data": {"ip": ["203.0.113.7"]}}), "valid address"),
        (httpx.Response(200, json={"data": {"ip": V6}}), "doesn't use IPv4"),
        (httpx.Response(503, json={"data": {}}), "HTTP 503"),
    ],
)
def test_bad_answers_become_failed_checks_never_findings(answer, words):
    fetched = fetch(ripe(V4, **{"whats-my-ip": answer}))
    assert words in fetched["families"]["ipv4"]["reason"]
    findings, checks = judged(fetched)
    assert statuses(checks)["recon.public.ipv4"] == "failed"
    assert not any(f.subject == "ipv4" for f in findings)
    assert statuses(checks)["recon.public.ipv6"] == "ran"


def test_a_timeout_is_a_failed_check():
    def slow(request):
        raise httpx.ReadTimeout("slow", request=request)

    fetched = fetch(ripe(V4, **{"whats-my-ip": slow}), ripe(V6, **{"whats-my-ip": slow}))
    for family in ("ipv4", "ipv6"):
        assert "took too long" in fetched["families"][family]["reason"]
    findings, checks = judged(fetched)
    assert {check.status for check in checks} == {"failed"}
    assert [f.rule for f in findings] == ["recon.public.sent"]
    assert judging.card(findings, checks)[0] == "Couldn't reach stat.ripe.net"


def test_no_ipv6_is_said_plainly():
    def unreachable(request):
        raise httpx.ConnectError("Network is unreachable", request=request)

    fetched = fetch(v6=ripe(V6, **{"whats-my-ip": unreachable}))
    _findings, checks = judged(fetched)
    ipv6 = next(check for check in checks if check.id == "recon.public.ipv6")
    assert ipv6.status == "failed" and "no IPv6, and that's normal" in ipv6.reason


@pytest.mark.parametrize(
    "info",
    [
        {"asns": ["64500"], "prefix": "198.51.100.0/24"},  # A network the address isn't in.
        {"asns": ["64500"], "prefix": "nonsense"},
        {"asns": "64500"},
    ],
)
def test_an_owner_that_does_not_add_up_is_failed_not_shown(info):
    answer = httpx.Response(200, json={"data": info})
    fetched = fetch(ripe(V4, **{"network-info": answer}))
    findings, checks = judged(fetched)
    assert statuses(checks)["recon.public.ipv4_owner"] == "failed"
    assert not any(f.rule == "recon.public.owner" and f.subject == "ipv4" for f in findings)
    assert any(f.rule == "recon.public.address" and f.subject == "ipv4" for f in findings)


def test_untrusted_names_are_cleaned_and_cut_short():
    holder = "\x1b[31m[bold]EVIL‮ ISP\x07" + "x" * 500
    fetched = fetch(ripe(V4, holder=holder))
    kept = fetched["families"]["ipv4"]["owner"]["asns"][0]["holder"]
    assert "\x1b" not in kept and "‮" not in kept and "\x07" not in kept
    assert kept.startswith("[bold]EVIL") and len(kept) <= network.MAX_NAME
    findings, _checks = judged(fetched)
    owner = next(f for f in findings if f.rule == "recon.public.owner" and f.subject == "ipv4")
    assert "\x1b" not in owner.title + owner.detail


def test_hand_made_bad_data_never_becomes_a_finding():
    bad = {"families": {"ipv4": {"status": "ok", "address": "999.1.1.1"}, "ipv6": "x"}}
    findings, checks = judged(bad)
    assert [f.rule for f in findings] == ["recon.public.sent"]
    assert {check.status for check in checks} == {"failed"}


def test_reverse_dns_is_checked(monkeypatch):
    monkeypatch.setattr(socket, "getnameinfo", lambda *a: ("host-7.example.net.", "0"))
    assert network.reverse_dns(V4) == {"status": "ok", "name": "host-7.example.net"}
    monkeypatch.setattr(socket, "getnameinfo", lambda *a: ("\x1b[31mbad name", "0"))
    assert network.reverse_dns(V4)["status"] == "failed"

    def none(*args):
        raise socket.gaierror(socket.EAI_NONAME, "no name")

    monkeypatch.setattr(socket, "getnameinfo", none)
    assert network.reverse_dns(V4) == {"status": "none"}


def test_a_slow_resolver_is_given_up_on(monkeypatch):
    release = threading.Event()
    monkeypatch.setattr(socket, "getnameinfo", lambda *a: release.wait(5) and ("x", "0"))
    try:
        assert network.reverse_dns(V4, seconds=0.1)["status"] == "failed"
    finally:
        release.set()


def test_reverse_names_are_findings():
    fetched = fetch(reverse=lambda address: {"status": "ok", "name": "line-7.town.example.net"})
    findings, checks = judged(fetched)
    assert statuses(checks)["recon.public.ipv4_reverse_dns"] == "ran"
    assert any(f.rule == "recon.public.reverse_dns" and "town" in f.title for f in findings)


# Judging.


def test_a_vpn_that_is_up_but_not_used_is_a_warning():
    findings, checks = judged(fetch(), links(WG))
    assert statuses(checks)["recon.public.vpn"] == "ran"
    warned = [f for f in findings if f.rule == "recon.vpn.not_used"]
    assert {f.subject for f in warned} == {"ipv4", "ipv6"}
    assert warned[0].severity == "medium" and warned[0].confidence == "possible"
    assert "wg0" in warned[0].detail
    assert "VPN may not be in use" in judging.card(findings, checks)


def test_a_vpn_address_with_a_vpn_up_is_fine():
    findings, _checks = judged(fetch(ripe(V4, holder=VPN), ripe(V6, holder=VPN)), links(WG))
    assert not any(f.rule == "recon.vpn.not_used" for f in findings)
    hosted = [f for f in findings if f.rule == "recon.public.hosting"]
    assert hosted and "most likely your VPN's address" in hosted[0].detail


def test_no_vpn_and_a_home_provider_says_nothing_about_vpns():
    findings, _checks = judged(fetch(), links())
    assert not any(f.rule.startswith(("recon.vpn", "recon.public.hosting")) for f in findings)


def test_ipv6_around_the_vpn_is_named():
    findings, _checks = judged(fetch(ripe(V4, holder=VPN), ripe(V6, holder=ISP)), links(WG))
    assert [f.subject for f in findings if f.rule == "recon.vpn.not_used"] == ["ipv6"]


def test_a_virtual_machines_tap_device_is_not_a_vpn():
    tap = {
        "ifname": "vnet0",
        "flags": ["UP"],
        "linkinfo": {"info_kind": "tun", "info_data": {"type": "tap"}},
    }
    down = {**WG, "flags": ["POINTOPOINT"]}
    assert judging.tunnels(links(tap, down)) == []
    assert judging.tunnels(links(WG)) == [{"name": "wg0", "kind": "wireguard"}]


def test_unreadable_interfaces_are_a_failed_check_not_no_vpn():
    findings, checks = judged(fetch(), {"ok": False, "failure": "missing_program", "stdout": ""})
    assert statuses(checks)["recon.public.vpn"] == "failed"
    assert not any(f.rule.startswith("recon.vpn") for f in findings)


def test_every_finding_has_saw_means_do_and_says_what_was_sent():
    fetched = fetch(reverse=lambda address: {"status": "ok", "name": "a.example.net"})
    findings, checks = judged(fetched, links(WG))
    for finding in findings:
        assert [line.split(" ")[0] for line in finding.detail.split("\n")] == [
            "Saw:",
            "Means:",
            "Do:",
        ]
    sent = next(f for f in findings if f.rule == "recon.public.sent")
    assert "6 HTTPS requests to stat.ripe.net" in sent.detail
    assert "get in touch" in sent.detail and "kept nothing" in sent.detail
    assert judging.card(findings, checks)[0] == f"IPv4: {V4}"


def test_not_looked_up_says_so_and_claims_nothing():
    findings, checks = judging.judge(judging.collect())
    assert findings == [] and [check.status for check in checks] == ["skipped"]
    assert judging.card(findings, checks)[1] == "p: look up (asks stat.ripe.net)"


# Asking first, every time.


@pytest.fixture
def lookups(monkeypatch):
    """Counts lookups, answering from the stand-in instead of the network."""
    calls = []
    real = network.lookup

    def lookup():
        calls.append(1)
        return real({"ipv4": ripe(V4), "ipv6": ripe(V6)}, no_reverse)

    monkeypatch.setattr(network, "lookup", lookup)

    def run(argv, timeout=None):
        return judging.probe.ProbeResult(argv, "[]", 0)

    monkeypatch.setattr(judging.probe, "run", run)
    return calls


def test_no_terminal_and_no_yes_is_refused(lookups):
    for arguments in (["recon", "public"], ["recon", "public", "--json"]):
        result = runner.invoke(build_app(discover()), arguments)
        assert result.exit_code == 2 and lookups == []
        assert "terminal to ask on" in " ".join(result.output.split())
    data = json.loads(runner.invoke(build_app(discover()), ["recon", "public", "--json"]).stdout)
    assert data["status"] == "error"


def test_the_question_names_the_host_and_no_means_nothing_is_sent(lookups, monkeypatch):
    monkeypatch.setattr(cli_public, "terminal", lambda: True)
    result = runner.invoke(build_app(discover()), ["recon", "public"], input="n\n")
    assert result.exit_code == 1 and lookups == []
    assert "Ask stat.ripe.net now?" in result.stderr and "Nothing was sent" in result.stderr
    result = runner.invoke(build_app(discover()), ["recon", "public"], input="\n")
    assert lookups == []


def test_yes_at_the_question_looks_up_once(lookups, monkeypatch):
    monkeypatch.setattr(cli_public, "terminal", lambda: True)
    result = runner.invoke(build_app(discover()), ["recon", "public", "--json"], input="y\n")
    assert result.exit_code == 0 and lookups == [1]
    # The test runner echoes the typed "y" to stdout. A real terminal doesn't.
    data = json.loads(result.stdout[result.stdout.index("{") :])
    assert any(f["rule"] == "recon.public.address" for f in data["findings"])


def test_yes_flag_skips_the_question_for_that_run_only(lookups, tmp_path):
    result = runner.invoke(build_app(discover()), ["recon", "public", "--yes"])
    assert result.exit_code == 0 and lookups == [1]
    assert V4 in result.stdout and "Athena asked stat.ripe.net" in result.stdout
    again = runner.invoke(build_app(discover()), ["recon", "public"])
    assert again.exit_code == 2 and lookups == [1]
    # Nothing was written down, and there's no way to save the address.
    assert not any(
        V4 in path.read_text(errors="ignore") for path in tmp_path.rglob("*") if path.is_file()
    )
    saving = runner.invoke(
        build_app(discover()), ["recon", "public", "--yes", "--save-snapshot", "x"]
    )
    assert saving.exit_code == 2 and lookups == [1]


def test_recon_and_the_background_job_send_nothing(lookups, monkeypatch):
    def sent(*args, **kwargs):
        raise NetworkUsed("an httpx request")

    monkeypatch.setattr(httpx.Client, "send", sent)
    for arguments in (["recon"], ["recon", "--json"], ["recon", "usb"], ["recon", "radio"]):
        result = runner.invoke(build_app(discover()), arguments)
        assert result.exit_code == 0, result.output
    from athena.domains.system import background

    background.tick(send=lambda found: None)
    assert lookups == []
    assert "public" not in report.DEFAULT


# The page.


def _host():
    from textual.app import App

    from athena.tools.recon.pane import ReconPane

    class Host(App):
        def compose(self):
            yield ReconPane()

    return Host()


def _screen(app) -> str:
    return "\n".join(strip.text for strip in app.screen._compositor.render_strips())


async def test_the_page_asks_naming_the_host_before_anything_is_sent(lookups):
    from athena.tools.recon.pane import ReconPane

    app = _host()
    async with app.run_test(size=(100, 40)) as pilot:
        app.query_one(ReconPane).focus()
        await pilot.press("p")
        await pilot.pause()
        assert "Ask stat.ripe.net now?" in _screen(app) and lookups == []
        await pilot.press("n")
        await pilot.pause()
        assert lookups == []
        await pilot.press("p")
        await pilot.pause()
        await pilot.press("y")
        for _ in range(60):
            await pilot.pause(0.05)
            if V4 in _screen(app):
                break
        assert lookups == [1] and f"IPv4: {V4}" in _screen(app)
        assert "stat.ripe.net" in app.query_one("#recon-status").render().plain
