"""Signing and checking library trust with `ssh-keygen -Y`, so it works across your machines.

The signers you accept are listed in `allowed_signers` in Athena's config folder, in the format
`ssh-keygen` defines: `name key-type key`. Nothing here raises; the answer says what went wrong.
"""

import os
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from athena.core import settings

NAMESPACE = "athena-lib-trust"
TIMEOUT = 10
MAX_FILE_BYTES = 64 * 1024


@dataclass(frozen=True)
class Result:
    ok: bool
    reason: str = ""
    signature: str = ""

    def __bool__(self) -> bool:
        return self.ok


def allowed_signers() -> Path:
    return settings.config_dir() / "allowed_signers"


def payload(entry_id: str, lf_sha256: str) -> bytes:
    return b"athena-lib-trust/1:" + f"{entry_id}:{lf_sha256}".encode()


def _run(args: list[str], data: bytes) -> tuple[int, bytes, str]:
    try:
        done = subprocess.run(
            ["ssh-keygen", *args],
            input=data,
            capture_output=True,
            timeout=TIMEOUT,
            check=False,
            # No terminal, so a protected key fails at once and never waits for a passphrase.
            start_new_session=True,
            env={**os.environ, "LC_ALL": "C", "SSH_ASKPASS_REQUIRE": "never"},
        )
    except FileNotFoundError:
        return 127, b"", "ssh-keygen isn't installed"
    except subprocess.TimeoutExpired:
        return 124, b"", "ssh-keygen took too long"
    except OSError as exc:
        return 126, b"", str(exc)
    lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
    return done.returncode, done.stdout, lines[-1] if lines else ""


def make_key(path: Path, comment: str) -> Result:
    """A new key with no passphrase, for one purpose. Never over an existing file."""
    if os.path.lexists(path):
        return Result(False, f"{path} already exists")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    code, _out, error = _run(["-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)], b"")
    return Result(code == 0, error)


def fingerprint(public_key: str) -> str:
    """A public key's SHA-256 fingerprint, for people to compare. Empty if it isn't a key."""
    with tempfile.TemporaryDirectory(prefix="athena-key-") as folder:
        path = Path(folder, "key.pub")
        path.write_text(public_key + "\n", encoding="utf-8")
        code, out, _error = _run(["-l", "-E", "sha256", "-f", str(path)], b"")
    words = out.decode("utf-8", "replace").split()
    return words[1] if code == 0 and len(words) > 1 else ""


def sign(entry_id: str, lf_sha256: str, key: str | Path) -> Result:
    path = os.path.abspath(os.path.expanduser(str(key)))
    code, out, error = _run(
        ["-Y", "sign", "-n", NAMESPACE, "-f", path], payload(entry_id, lf_sha256)
    )
    if code != 0:
        return Result(False, error or "signing failed")
    return Result(True, signature=out.decode("ascii", "replace"))


def _read_signers() -> bytes:
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(allowed_signers(), flags), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise OSError("not a regular file")
        return source.read(MAX_FILE_BYTES)


def verify_trust(entry_id: str, lf_sha256: str, signature: str) -> Result:
    """Whether someone in allowed_signers signed exactly this entry."""
    if not signature or len(signature) > MAX_FILE_BYTES:
        return Result(False, "no usable signature")
    try:
        signers = _read_signers()
    except OSError:
        return Result(False, "there's no readable allowed_signers file")
    with tempfile.TemporaryDirectory(prefix="athena-sig-") as folder:
        accepted = Path(folder, "allowed_signers")
        accepted.write_bytes(signers)
        signed = Path(folder, "signature")
        signed.write_text(signature, encoding="utf-8")
        data = payload(entry_id, lf_sha256)
        code, out, error = _run(
            ["-Y", "find-principals", "-s", str(signed), "-f", str(accepted)], b""
        )
        if code != 0:
            return Result(False, error or "not an accepted signer")
        for principal in out.decode("utf-8", "replace").splitlines():
            if not principal or principal.startswith("-"):
                continue
            args = ["-Y", "verify", "-f", str(accepted), "-I", principal, "-n", NAMESPACE]
            code, _out, error = _run([*args, "-s", str(signed)], data)
            if code == 0:
                return Result(True)
    return Result(False, error or "the signature doesn't match")
