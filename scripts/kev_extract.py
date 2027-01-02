"""Write Recon's list of device product lines that attackers exploit, from CISA's catalogue.

CISA's Known Exploited Vulnerabilities catalogue is public domain. Download it once, outside the
repo, then run:

    uv run python scripts/kev_extract.py PATH/TO/known_exploited_vulnerabilities.json [--out FILE]

It writes `packages/recon/src/athena/parts/recon/kev_devices.json`, the only file Recon reads for
this. The same input always gives the same bytes. Only entries for consumer and small-office
network devices are kept. PCs, phones, servers, browsers, enterprise firewalls and chip or module
makers are left out, and so are software products that run on a person's own machine.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHIPPED = ROOT / "packages/recon/src/athena/parts/recon/kev_devices.json"
SOURCE = "CISA Known Exploited Vulnerabilities catalogue (public domain)"

# Vendors (as CISA spells them) whose products are routers, cameras, NAS, Wi-Fi or similar.
KEEP_VENDORS = frozenset(
    {
        "ASUS",
        "Amcrest",
        "Cisco",  # Only its small-business routers, below.
        "D-Link",
        "D-Link and TRENDnet",
        "Dahua",
        "Dasan",
        "Digiever",
        "DrayTek",
        "Edimax",
        "GeoVision",
        "Hikvision",
        "MikroTik",
        "Netis",
        "NETGEAR",
        "NUUO",
        "PTZOptics",
        "QNAP",
        "QNAP Systems",
        "Reolink",
        "Sumavision",
        "Synology",
        "TerraMaster",
        "Tenda",
        "TP-Link",
        "TVT",
        "Ubiquiti",
        "Zyxel",
    }
)
# For a vendor that also makes enterprise gear, keep only products matching this.
ONLY_PRODUCTS = {"Cisco": re.compile(r"\bRV\b|Small Business")}
# Software that runs on a PC or server, even when the vendor is a router maker.
LEAVE_OUT_PRODUCTS = re.compile(r"Live Update|Helpdesk|VigorConnect")
# CISA says a product "is" or "has reached" end of life. "could be" is only a hedge, so it
# doesn't count.
EOL_SAYS = re.compile(
    r"\b(?:is|are)\s+(?:now\s+)?(?:end[- ]of[- ]life|EOL)\b"
    r"|\b(?:has|have)\s+reached\s+(?:their\s+|its\s+)?"
    r"(?:end[- ]of[- ]life|EOL|end[- ]of[- ]service)\b",
    re.IGNORECASE,
)


def keep(entry: dict) -> bool:
    vendor, product = entry.get("vendorProject", ""), entry.get("product", "")
    if vendor not in KEEP_VENDORS or LEAVE_OUT_PRODUCTS.search(product):
        return False
    only = ONLY_PRODUCTS.get(vendor)
    return only is None or bool(only.search(product))


def is_eol(entry: dict) -> bool:
    return bool(
        EOL_SAYS.search(f"{entry.get('shortDescription', '')} {entry.get('requiredAction', '')}")
    )


def build(catalogue: dict) -> dict:
    """The shipped list, from CISA's catalogue. Pure: same input, same output."""
    entries = [
        {
            "vendor": entry.get("vendorProject", ""),
            "product": entry.get("product", ""),
            "cve": entry.get("cveID", ""),
            "added": entry.get("dateAdded", ""),
            "eol": is_eol(entry),
        }
        for entry in catalogue["vulnerabilities"]
        if keep(entry)
    ]
    entries.sort(key=lambda e: (e["vendor"].casefold(), e["product"].casefold(), e["cve"]))
    return {
        "source": SOURCE,
        "catalogue_version": catalogue["catalogVersion"],
        "released": catalogue["dateReleased"][:10],
        "entries": entries,
    }


def render(data: dict) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    out = SHIPPED
    if "--out" in args:
        at = args.index("--out")
        if at + 1 >= len(args):
            print("usage: kev_extract.py CATALOGUE.json [--out FILE]", file=sys.stderr)
            return 2
        out = Path(args[at + 1])
        del args[at : at + 2]
    if len(args) != 1:
        print("usage: kev_extract.py CATALOGUE.json [--out FILE]", file=sys.stderr)
        return 2
    try:
        catalogue = json.loads(Path(args[0]).read_text(encoding="utf-8"))
        data = build(catalogue)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"not a CISA KEV catalogue: {exc}", file=sys.stderr)
        return 1
    out.write_text(render(data), encoding="utf-8")
    vendors = {e["vendor"] for e in data["entries"]}
    print(f"kept {len(data['entries'])} entries from {len(vendors)} vendors -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
