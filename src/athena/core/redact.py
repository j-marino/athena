"""Hiding secrets and personal details in text, and noticing what would leak."""

import re

HIDDEN = "••••"

_SECRETS = (
    # A whole private key, or what's left of one that was cut off.
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
            r"(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|.*\Z)",
            re.DOTALL,
        ),
        HIDDEN,
    ),
    # --password=x, --token x, -p x for tools where -p is a password
    (
        re.compile(r"(?i)(--?(?:pass(?:word|wd|phrase)?|token|secret|api[-_]?key|auth)[= ])(\S+)"),
        r"\1" + HIDDEN,
    ),
    (
        re.compile(r"(?i)\b(\w*(?:pass(?:word)?|token|secret|api_?key|private_?key)\w*=)(\S+)"),
        r"\1" + HIDDEN,
    ),
    # Lines of a .env file.
    (
        re.compile(
            r"(?m)^(\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD)[A-Z0-9_]*\s*=\s*)"
            r"(\S+)"
        ),
        r"\1" + HIDDEN,
    ),
    (re.compile(r"(://[^/\s:@]+:)[^@\s/]+@"), r"\1" + HIDDEN + "@"),
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic|token)\s+)\S+"), r"\1" + HIDDEN),
    (re.compile(r"\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}"), r"\1" + HIDDEN),
    (re.compile(r"(?i)\b(sshpass\s+-p\s*)(\S+)"), r"\1" + HIDDEN),
    (re.compile(r"(?i)\b(mysql\b[^|;&]*?\s-p)(\S+)"), r"\1" + HIDDEN),
    # Tokens that can be told by their shape: JWTs, then AWS, GitHub, Slack and sk- style keys.
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), HIDDEN),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), HIDDEN),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"), HIDDEN),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"), HIDDEN),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), HIDDEN),
)
_HOME = re.compile(r"/home/(?!<user>)[A-Za-z0-9._-]+")
# Tailscale's addresses: 100.64.0.0/10, and its IPv6 block.
_TAILSCALE_IP = re.compile(
    r"(?<![\d.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2}(?![\d.])"
    r"|\bfd7a:115c:a1e0:[0-9a-fA-F:]+"
)
_TAILNET = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+ts\.net\b", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")


def redact_secrets(text: str) -> str:
    """Passwords, tokens and keys, hidden."""
    for pattern, replacement in _SECRETS:
        text = pattern.sub(replacement, text)
    return text


def redact_sensitive(text: str) -> str:
    """Secrets, and what says who and where you are."""
    text = _HOME.sub("/home/<user>", redact_secrets(text))
    text = _TAILSCALE_IP.sub("<tailscale-ip>", text)
    return _TAILNET.sub("<tailnet-host>", text)


def contains_personal_leak(text: str) -> list[str]:
    """Which kinds of private detail are in the text. Empty means none that Athena can tell."""
    found = []
    if redact_secrets(text) != text:
        found.append("secret")
    for name, pattern in (
        ("home_path", _HOME),
        ("tailscale_ip", _TAILSCALE_IP),
        ("tailnet_host", _TAILNET),
        ("email", _EMAIL),
    ):
        if pattern.search(text):
            found.append(name)
    return found
