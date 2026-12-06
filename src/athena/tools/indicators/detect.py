"""Recognises security indicators in text. Nothing here contacts the network."""

import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from athena.core.suggestion import COPY, OPEN_URL, Suggestion

TOOL_NAME = "indicators"
MAX_ITEMS_PER_KIND = 3

_URL = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
_DEFANGED_URL = re.compile(r"h[xX]{2}ps?(?:://|\[://\]|\[:\]//)[^\s<>\"'`]+", re.IGNORECASE)
_DEFANGED_DOT = re.compile(r"\[\.\]|\(\.\)|\[dot\]", re.IGNORECASE)
_DEFANGED_HOST = re.compile(
    r"[A-Za-z0-9-]+(?:(?:\[\.\]|\(\.\)|\[dot\])[A-Za-z0-9-]+)+", re.IGNORECASE
)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_DOMAIN = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,24}")
TRACKING_PREFIXES = ("utm_", "mc_")
TRACKING_NAMES = frozenset(
    {
        "fbclid",
        "gclid",
        "dclid",
        "gbraid",
        "wbraid",
        "igshid",
        "msclkid",
        "yclid",
        "twclid",
        "ttclid",
    }
)
# Common file extensions, so that something like main.py isn't mistaken for a domain.
NOT_TLDS = frozenset(
    {
        "py",
        "js",
        "ts",
        "md",
        "txt",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "pdf",
        "zip",
        "json",
        "html",
        "css",
    }
)


def suggest(text: str) -> list[Suggestion]:
    return [
        *_defanged(text),
        *_urls(text),
        *_cves(text),
        *_ips(text),
        *_domain(text),
    ]


def refang(text: str) -> str:
    text = re.sub(r"h[xX]{2}p", "http", text, flags=re.IGNORECASE)
    text = text.replace("[://]", "://").replace("[:]//", "://")
    return _DEFANGED_DOT.sub(".", text)


def strip_tracking(url: str) -> str:
    """Remove tracking parameters. The URL is returned unchanged if it has none or is malformed."""
    try:
        parts = urlsplit(url)
        kept = [
            (key, value)
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
            if not _is_tracking(key)
        ]
    except ValueError:
        return url
    if len(kept) == len(parse_qsl(parts.query, keep_blank_values=True)):
        return url
    return urlunsplit(parts._replace(query=urlencode(kept)))


def _is_tracking(key: str) -> bool:
    lowered = key.casefold()
    return lowered in TRACKING_NAMES or lowered.startswith(TRACKING_PREFIXES)


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))[:MAX_ITEMS_PER_KIND]


def _trim(url: str) -> str:
    return url.rstrip(".,;:!?)]}")


def _defanged(text: str) -> list[Suggestion]:
    # Defanged links are written that way because they may be dangerous, so they're never opened.
    found = [match.group() for match in _DEFANGED_URL.finditer(text)]
    remaining = _DEFANGED_URL.sub(" ", text)
    found += [match.group() for match in _DEFANGED_HOST.finditer(remaining)]
    results = []
    for item in _unique(found):
        clean = refang(_trim(item))
        preview = f"This was defanged, so it may be dangerous. Athena won't open it.\n{clean}"
        results.append(Suggestion(TOOL_NAME, "Copy refanged", COPY, clean, preview))
    return results


def _urls(text: str) -> list[Suggestion]:
    results = []
    for url in _unique([_trim(match.group()) for match in _URL.finditer(text)]):
        if not _has_host(url):
            continue
        results.append(Suggestion(TOOL_NAME, "Open link", OPEN_URL, url, url))
        clean = strip_tracking(url)
        if clean != url:
            preview = f"Removes tags that tell a site where you clicked from:\n{clean}"
            results.append(Suggestion(TOOL_NAME, "Copy clean link", COPY, clean, preview))
    return results


def _has_host(url: str) -> bool:
    try:
        return bool(urlsplit(url).hostname)
    except ValueError:
        return False


def _cves(text: str) -> list[Suggestion]:
    results = []
    for cve in _unique([match.group().upper() for match in _CVE.finditer(text)]):
        url = f"https://nvd.nist.gov/vuln/detail/{cve}"
        results.append(Suggestion(TOOL_NAME, f"Open {cve}", OPEN_URL, url, url))
    return results


def _ips(text: str) -> list[Suggestion]:
    results = []
    for candidate in _unique([match.group() for match in _IPV4.finditer(_without_urls(text))]):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        scope = "public" if address.is_global else "private or reserved"
        preview = f"This is a {scope} address."
        results.append(Suggestion(TOOL_NAME, f"Copy IP {candidate}", COPY, candidate, preview))
        if address.is_global:
            url = f"https://www.whois.com/whois/{candidate}"
            results.append(Suggestion(TOOL_NAME, f"WHOIS {candidate}", OPEN_URL, url, url))
    return results


def _without_urls(text: str) -> str:
    return _URL.sub(" ", _DEFANGED_URL.sub(" ", text))


def _has_domain_casing(text: str) -> bool:
    """Reject mixed case inside a label, as in a JWT or a dotted code identifier."""
    return text.isupper() or all(label[1:] == label[1:].lower() for label in text.split("."))


def _domain(text: str) -> list[Suggestion]:
    # Only a lone token counts. Inside ordinary text, this would match too many other things.
    text = text.strip()
    if not _DOMAIN.fullmatch(text) or text.rsplit(".", 1)[-1].casefold() in NOT_TLDS:
        return []
    if not _has_domain_casing(text):
        return []
    url = f"https://www.whois.com/whois/{text.casefold()}"
    return [Suggestion(TOOL_NAME, f"WHOIS {text}", OPEN_URL, url, url, confidence="low")]
