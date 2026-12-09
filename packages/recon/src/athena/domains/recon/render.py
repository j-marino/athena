"""Text output for recon, shared by the CLI and the TUI. Pure: judged sections in, Rich text out.

The layout is core's (`athena.core.report_view`), the same as the overview's: counts first, then
a heading per section with its own counts, then its findings, worst first, each after a status
word. This file only says how recon talks.

Recon's findings are written as Saw / Means / Do, one paragraph each. Core's renderer keeps those
lines, wraps each under the title with its label in bold, and puts the commands after them as
`> Title:` and `$ command`, so what it means and what to do stay apart. Recon's info findings are
things it saw, not proof that all is well, so they show as INFO rather than OK.

Recon's reasons for a check that didn't run are already sentences for a person, so they're shown
as they are, after the check's name. Everything shown goes through `sanitize` and plain
`Text(...)`, since device and network names are chosen by someone else.
"""

from collections.abc import Iterator
from dataclasses import replace

from rich.text import Text

from athena.contract import SEVERITY_ORDER, Check, Finding, Report
from athena.core import report_view as rv
from athena.domains.recon import network
from athena.domains.recon.sections import SECTIONS

Judged = dict[str, tuple[list[Finding], list[Check]]]

# What each check looks at. A check missing here is still shown, as "one of the checks in this
# section", with its reason: its id never is.
CHECK_NAMES = {
    "recon.hardware": "what's plugged in",
    "recon.connections": "what this machine talks to",
    "recon.radio": "the Wi-Fi and Bluetooth around you",
    "recon.public": "what the internet sees of this connection",
    "recon.hardware.usb_devices": "which USB devices are plugged in",
    "recon.hardware.usb_interfaces": "what each USB device says it can do",
    "recon.hardware.usb_names": "the makers' names for USB devices",
    "recon.hardware.input_devices": "which keyboards and mice there are",
    "recon.hardware.plug_events": "what was plugged in this boot",
    "recon.hardware.trust_at_plug": "whether new USB devices are trusted at once",
    "recon.hardware.usbguard": "whether USBGuard is on",
    "recon.hardware.automount": "whether disks open by themselves",
    "recon.hardware.autorun": "whether anything runs when a disk is plugged in",
    "recon.hardware.iommu": "whether devices are kept from reading memory directly",
    "recon.hardware.thunderbolt": "which Thunderbolt devices there are",
    "recon.connections.sockets": "which connections are open",
    "recon.connections.firewall": "what your firewall lets in",
    "recon.connections.programs": "which programs the connections belong to",
    "recon.connections.owners": "who owns the other end of each connection",
    "recon.connections.routes": "where your traffic is sent",
    "recon.connections.default_route": "where your traffic is sent",
    "recon.connections.vpn": "whether a VPN is on",
    "recon.connections.ipv6": "whether IPv6 is in use",
    "recon.connections.dns": "where your name lookups go",
    "recon.connections.dns_over_tls": "whether your name lookups are encrypted",
    "recon.radio.wifi": "the Wi-Fi networks nearby",
    "recon.radio.saved": "how many Wi-Fi networks are saved",
    "recon.radio.address": "whether your Wi-Fi address is random",
    "recon.radio.bluetooth": "whether Bluetooth is on",
    "recon.radio.bluetooth_nearby": "the Bluetooth devices nearby",
    "recon.public.ipv4": "your public IPv4 address",
    "recon.public.ipv6": "your public IPv6 address",
    "recon.public.ipv4_owner": "who owns your public IPv4 address",
    "recon.public.ipv6_owner": "who owns your public IPv6 address",
    "recon.public.ipv4_reverse_dns": "your IPv4 address's name",
    "recon.public.ipv6_reverse_dns": "your IPv6 address's name",
    "recon.public.vpn": "whether the internet sees your VPN",
    "recon.image.checks": "the image with Athena's own checks",
    # The Recon page shows a network scan's findings beside the sections.
    **network.CHECK_NAMES,
}
WORDS = rv.Words(
    subject="Recon",
    names=CHECK_NAMES,
    plain_reasons=True,
    fine="info",
    info_meaning="nothing wrong, for your information",
    info_count="for your information",
    shell_quote=True,
)
TIP = "Add --details for every explanation and command. athena recon usb shows one section."


def build(judged: Judged, extra: dict[str, str] | None = None) -> rv.View:
    """Recon's sections, in the page's order, as core's view. Only checks that didn't run show.

    `extra` names more parts by title, like the page's network scan, which isn't a section.
    """
    titles = {name: module.TITLE for name, module in SECTIONS.items() if name in judged}
    titles |= {name: title for name, title in (extra or {}).items() if name in judged}

    def findings() -> Iterator[tuple[str, Finding]]:
        for name in titles:
            ordered = sorted(
                judged[name][0], key=lambda f: (SEVERITY_ORDER[f.severity], f.rule, f.id)
            )
            yield from ((name, finding) for finding in ordered)

    checks = ((name, check) for name in titles for check in judged[name][1])
    return rv.build(titles, findings(), checks, WORDS)


def renderables(
    judged: Judged, details: bool = False, brief: bool = False, unicode: bool | None = None
) -> Iterator:
    """The whole report, for `Console.print`. --brief leaves out only INFO items."""
    yield from rv.renderables(build(judged), details, brief, unicode, TIP)


def text(judged: Judged, details: bool = False, brief: bool = False, width: int = 80) -> str:
    """The report as it would be piped. For tests."""
    return rv.to_text(renderables(judged, details, brief), width)


def image_view(report: Report) -> rv.View:
    """`athena recon usb image`: one section, what's on the stick, with what couldn't be read."""
    return rv.build(
        {"image": "What's on it"},
        (("image", finding) for finding in report.ordered_findings()),
        (("image", check) for check in report.checks),
        replace(WORDS, subject="This image"),
    )


def finding_lines(finding: Finding, width: int = 80) -> list[Text]:
    """One finding in full, as styled lines, the way the report shows it."""
    item = rv.item_from_finding(finding, set(), words=WORDS)
    return rv.item_lines(item, True, width)
