"""The quick checks that break weak RSA in CTFs: shared primes, a small e, close primes, small
factors. It's only arithmetic on numbers from the file, and each step is explained.
"""

import math
import re
from dataclasses import dataclass, field
from itertools import combinations

from athena.core.sanitize import sanitize
from athena.domains.ctf.flags import find_flags

_SECTION = re.compile(r"^\s*(?:\[([^\]]+)\]|#+\s*(.+?)\s*:?\s*$)")
_VALUE = re.compile(r"(?i)^\s*([a-z_][\w]*)\s*[=:]\s*(0x[0-9a-f]+|\d+)\s*$")
FERMAT_STEPS = 50_000
TRIAL_PRIMES_UP_TO = 100_000


@dataclass
class Key:
    label: str
    n: int
    e: int | None = None
    ciphertexts: list[int] = field(default_factory=list)


@dataclass(frozen=True)
class Break:
    key: Key
    p: int
    q: int
    how: str


def parse(text: str) -> tuple[list[Key], list[int], list[int]]:
    """Keys (each n with the e beside it), every e, and every ciphertext in the file."""
    keys: list[Key] = []
    exponents: list[int] = []
    ciphertexts: list[int] = []
    section = "key"
    current: Key | None = None
    for line in text.splitlines():
        heading = _SECTION.match(line)
        if heading and not _VALUE.match(line):
            section = (heading[1] or heading[2] or section).strip()
            current = None
            continue
        match = _VALUE.match(line)
        if not match:
            continue
        name, raw = match[1].casefold(), match[2]
        value = int(raw, 16) if raw.casefold().startswith("0x") else int(raw)
        if name in ("n", "modulus") or re.fullmatch(r"n_?\d+", name):
            current = Key(section if name in ("n", "modulus") else f"{section} {name}", value)
            keys.append(current)
        elif name in ("e", "exponent") or re.fullmatch(r"e_?\d+", name):
            exponents.append(value)
            if current is not None and current.e is None:
                current.e = value
        elif name in ("c", "ct", "ciphertext", "m_enc") or re.fullmatch(r"c_?\d+", name):
            ciphertexts.append(value)
            if current is not None:
                current.ciphertexts.append(value)
    for key in keys:
        if key.e is None and exponents:
            key.e = exponents[0]
    return keys, exponents, ciphertexts


def analyse(text: str, prefix: str = "") -> list[tuple[str, str, str, str]]:
    """(kind, title, detail, rule) results: what broke, and the message if it decrypts."""
    keys, exponents, ciphertexts = parse(text)
    if not keys:
        return []
    results: list[tuple[str, str, str, str]] = []
    breaks = _shared_primes(keys)
    for key in keys:
        if not any(found.key is key for found in breaks):
            found = _single(key)
            if found:
                breaks.append(found)
    for found in breaks:
        results += _decrypt(found, ciphertexts or found.key.ciphertexts, exponents, prefix)
    if not breaks:
        results += _small_e(keys, ciphertexts, prefix)
    if not results:
        results.append(
            (
                "tip",
                f"Found {len(keys)} RSA key{'s' if len(keys) > 1 else ''}, but the quick checks "
                "didn't break them",
                "Athena tried shared primes between keys, close primes (Fermat), small factors and "
                "a small e. Next, look up n on factordb.com, or try RsaCtfTool's other attacks.",
                "ctf.rsa.unbroken",
            )
        )
    return results


def _shared_primes(keys: list[Key]) -> list[Break]:
    breaks = []
    for first, second in combinations(keys, 2):
        if first.n == second.n:
            continue
        shared = math.gcd(first.n, second.n)
        if 1 < shared < first.n:
            how = (
                f"{first.label} and {second.label} share a prime factor. Keys made with a weak "
                "random number generator can share primes, and gcd(n1, n2) finds it instantly. "
                "Then q = n / p for each key."
            )
            breaks.append(Break(first, shared, first.n // shared, how))
            breaks.append(Break(second, shared, second.n // shared, how))
    return breaks


def _single(key: Key) -> Break | None:
    n = key.n
    if n < 2:
        return None
    for prime in _small_primes():
        if n % prime == 0 and n != prime:
            return Break(key, prime, n // prime, f"n has a small factor, {prime}.")
    root = math.isqrt(n)
    if root * root == n:
        return Break(key, root, root, "n is a square (p = q), so p is its square root.")
    a = root + 1 if root * root < n else root
    for _ in range(FERMAT_STEPS):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return Break(
                key,
                a - b,
                a + b,
                "p and q are close together, so Fermat's method finds them: n = a² - b², "
                "with p = a - b and q = a + b.",
            )
        a += 1
    if pow(2, n - 1, n) == 1:
        return Break(key, n, 1, "n itself is prime, so phi(n) = n - 1.")
    return None


def _decrypt(found: Break, ciphertexts: list[int], exponents: list[int], prefix: str):
    key = found.key
    phi = (found.p - 1) * (found.q - 1) if found.q != 1 else found.p - 1
    if found.p == found.q:
        phi = found.p * (found.p - 1)
    results = []
    header = f"How: {found.how}\np = {_short(found.p)}\nq = {_short(found.q)}"
    for e in [key.e] if key.e else exponents or [65537]:
        try:
            d = pow(e, -1, phi)
        except ValueError:
            continue
        for c in ciphertexts:
            if c >= key.n:
                continue
            message = _bytes(pow(c, d, key.n))
            hits = find_flags(message, prefix, try_xor=False)
            steps = (
                f"{header}\nphi = (p - 1)(q - 1)\nd = e⁻¹ mod phi (e = {e})\nm = c^d mod n\n"
                f"Message: {sanitize(message.decode('utf-8', 'replace'))[:300]}"
            )
            if hits:
                return [("flag", sanitize(hits[0].value), steps + "\n\n" + _script(key, e, c), "")]
            if _readable(message):
                results.append(
                    (
                        "clue",
                        f"Decrypted a message with {key.label}'s key",
                        steps,
                        "ctf.rsa.decrypted",
                    )
                )
    if not results:
        results.append(("clue", f"{key.label}'s key is broken", header, "ctf.rsa.broken_key"))
    return results


def _small_e(keys: list[Key], ciphertexts: list[int], prefix: str):
    results = []
    for key in keys:
        e = key.e or 0
        if not 1 < e <= 17:
            continue
        for c in ciphertexts:
            root = _iroot(c, e)
            if root is not None:
                message = _bytes(root)
                hits = find_flags(message, prefix, try_xor=False)
                detail = (
                    f"How: e is only {e}, and the message was small enough that m^{e} < n, so "
                    f"no wrap-around happened. The {e}th root of c is the message.\n"
                    f"Message: {sanitize(message.decode('utf-8', 'replace'))[:300]}"
                )
                kind, title = (
                    ("flag", sanitize(hits[0].value))
                    if hits
                    else (
                        "clue",
                        "Small e: the message is just the root of c",
                    )
                )
                results.append((kind, title, detail, "" if hits else "ctf.rsa.small_e"))
    return results


def _script(key: Key, e: int, c: int) -> str:
    return (
        "To do it yourself in Python:\n"
        "  from math import gcd\n"
        "  p = gcd(n1, n2)  # or however p was found\n"
        "  q = n1 // p\n"
        "  d = pow(e, -1, (p - 1) * (q - 1))\n"
        "  m = pow(c, d, n1)\n"
        "  print(m.to_bytes((m.bit_length() + 7) // 8, 'big'))"
    )


def _iroot(value: int, k: int) -> int | None:
    low, high = 0, 1 << (value.bit_length() // k + 1)
    while low < high:
        middle = (low + high) // 2
        power = middle**k
        if power == value:
            return middle
        if power < value:
            low = middle + 1
        else:
            high = middle
    return None


def _small_primes():
    sieve = bytearray([1]) * (TRIAL_PRIMES_UP_TO + 1)
    sieve[:2] = b"\x00\x00"
    for number in range(2, math.isqrt(TRIAL_PRIMES_UP_TO) + 1):
        if sieve[number]:
            sieve[number * number :: number] = bytearray(len(sieve[number * number :: number]))
    return (number for number, prime in enumerate(sieve) if prime)


def _bytes(value: int) -> bytes:
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


def _readable(data: bytes) -> bool:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return bool(text) and sum(char.isprintable() for char in text) / len(text) > 0.9


def _short(value: int) -> str:
    text = str(value)
    return text if len(text) <= 40 else f"{text[:18]}...{text[-18:]} ({value.bit_length()} bits)"
