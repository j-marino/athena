"""What a subject has to download first, and only after a person has agreed.

Nothing else in games uses the network. `athena games get SUBJECT` shows the size and asks, fetches
each file from where it's officially published, and refuses anything whose SHA-256 isn't the fixed
one written below. Programs are stored under the cache and only ever run in the sandbox.

To update the versions, take each SHA-256 from the upstream release: the .sha256 file next to each
Kubernetes binary, etcd's SHA256SUMS, and the digest on each KWOK release file on GitHub.
"""

import hashlib
import os
import platform
import shutil
import tarfile
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

KUBERNETES = "v1.37.4"
ETCD = "v3.7.4"
KWOK = "v0.8.0"
_K8S = f"https://dl.k8s.io/release/{KUBERNETES}/bin/linux"
_ETCD = f"https://github.com/etcd-io/etcd/releases/download/{ETCD}"
_KWOK = f"https://github.com/kubernetes-sigs/kwok/releases/download/{KWOK}"
FOLDER = "downloads"
# For tests and level authors, so a large download can be shared and kept out of a real cache.
OVERRIDE = "ATHENA_GAMES_DOWNLOADS"
TIMEOUT_SECONDS = 60
CHUNK = 1 << 20
FOR_BACKEND = {"container": "docker", "cluster": "kubernetes"}


class DownloadError(Exception):
    """A download couldn't be finished or didn't match. Nothing is kept."""


@dataclass(frozen=True)
class File:
    name: str
    url: str
    sha256: str
    size: int
    member: str = ""  # For a release packed in a tar.gz: the one file to take out of it.


def _kube(arch: str, name: str, sha256: str, size: int) -> File:
    return File(name, f"{_K8S}/{arch}/{name}", sha256, size)


_PROGRAMS = {
    "x86_64": (
        _kube(
            "amd64",
            "kubectl",
            "dbb78632a3ce9f64c5dbe98bf4200d3063ef67f806745cdf95caf0e1497f4ca8",
            61964450,
        ),
        _kube(
            "amd64",
            "kube-apiserver",
            "e577946745b75dde78963ea034a0bc5928226af7be96523cc6ce1e0bac134715",
            95965346,
        ),
        _kube(
            "amd64",
            "kube-controller-manager",
            "eaffef3cd536741b6d55575d729dc5e58613a62079efdc727e92c165e3689099",
            79519906,
        ),
        _kube(
            "amd64",
            "kube-scheduler",
            "16d7e088a0ddf345e9552251d637a2d0b40006a5ad20b37991779adcbaff6fb6",
            51167394,
        ),
        File(
            "etcd",
            f"{_ETCD}/etcd-{ETCD}-linux-amd64.tar.gz",
            "a0d47d07d081c12611fe69dc81a16ae8dd758401c0fe3a83d508823a1dac558e",
            23946843,
            member=f"etcd-{ETCD}-linux-amd64/etcd",
        ),
        File(
            "kwok",
            f"{_KWOK}/kwok-linux-amd64",
            "f5a4385a2ae1b9dd7f8acae18e002a75c0ebba124ae9d7259aa8dadb50711f46",
            90914245,
        ),
    ),
    "aarch64": (
        _kube(
            "arm64",
            "kubectl",
            "266da77a984d697e61062c7e37ddfee81b95804913ea7e564a9188a04784d871",
            57999522,
        ),
        _kube(
            "arm64",
            "kube-apiserver",
            "684a9d943383e94eaf83c04883949faa83d7e1b8cf1ddbad747ff67cd66e6d41",
            88801442,
        ),
        _kube(
            "arm64",
            "kube-controller-manager",
            "d8778af88420ee83fdfcc9641e35b04d87b305efbe9b2361e8940d7946e3533f",
            73662626,
        ),
        _kube(
            "arm64",
            "kube-scheduler",
            "214fbb1b11e49f7064f0a1e03c6fd192be10dd7aae370c6bc8845365fd185cf9",
            47775906,
        ),
        File(
            "etcd",
            f"{_ETCD}/etcd-{ETCD}-linux-arm64.tar.gz",
            "3f5d12a3b4119141bd5bc80a0a895100d049d6c85a2c76b1bb767204a899024a",
            21926727,
            member=f"etcd-{ETCD}-linux-arm64/etcd",
        ),
        File(
            "kwok",
            f"{_KWOK}/kwok-linux-arm64",
            "628f7d277860f524a2a775c217adcc58828e7b59ab0933680315784f1b8b0e37",
            85845973,
        ),
    ),
}
# One image, by the digest of its multi-platform index, read from the registry. Podman checks every
# layer against it while pulling, and the index covers both processors listed above.
ALPINE = "docker.io/library/alpine"
ALPINE_TAG = "3.23"
ALPINE_DIGEST = "sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2"
ALPINE_SIZE = {"x86_64": 3852589, "aarch64": 4190221}
SUBJECTS = {"docker", "kubernetes"}


def _arch() -> str:
    return platform.machine()


def root() -> Path:
    override = os.environ.get(OVERRIDE)
    if override:
        return Path(override)
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "athena" / "games" / FOLDER


def supported() -> bool:
    return _arch() in _PROGRAMS


def programs_dir() -> Path:
    """Where the Kubernetes programs go. A new version gets a new folder, and the old one goes."""
    return root() / f"kubernetes-{KUBERNETES}-{_arch()}"


def image_file() -> Path:
    """The Alpine image, as a plain file a level's private store loads from."""
    return root() / f"alpine-{ALPINE_DIGEST.removeprefix('sha256:')[:16]}-{_arch()}.tar"


def total_size(subject: str) -> int:
    if subject == "docker":
        return ALPINE_SIZE.get(_arch(), 0)
    return sum(item.size for item in _PROGRAMS.get(_arch(), ()))


def present(subject: str) -> bool:
    if subject == "docker":
        return image_file().is_file()
    files = _PROGRAMS.get(_arch(), ())
    return bool(files) and all((programs_dir() / item.name).is_file() for item in files)


def describe(subject: str) -> str:
    """What will happen, for a person to agree to."""
    size = total_size(subject) / 1e6
    if subject == "docker":
        return (
            f"The Docker levels need one small image, Alpine Linux {ALPINE_TAG}. It's {size:.1f} "
            f"MB, from Docker Hub, pinned to {ALPINE_DIGEST[:19]}... It's kept in {root()}. "
            "Levels use it in a private store of their own, and never your own images."
        )
    return (
        f"The Kubernetes levels need six programs, {size:.0f} MB in all: kubectl, kube-apiserver, "
        f"kube-controller-manager and kube-scheduler {KUBERNETES} from dl.k8s.io, etcd {ETCD} and "
        f"kwok {KWOK} from GitHub. Each is checked against a fixed SHA-256, kept in {root()}, and "
        "only ever run in the sandbox, with no network. A lab uses about 450 MB of memory."
    )


def _fetch(item: File, target: Path, tell: Callable[[str], None] | None) -> None:
    """Save one file while checking it. It's only kept if the size and SHA-256 are right."""
    if tell:
        tell(f"Getting {item.name} ({item.size / 1e6:.0f} MB)")
    digest = hashlib.sha256()
    length = 0
    try:
        with urllib.request.urlopen(item.url, timeout=TIMEOUT_SECONDS) as response:
            with target.open("wb") as output:
                while chunk := response.read(CHUNK):
                    length += len(chunk)
                    if length > item.size:
                        raise DownloadError(f"{item.name} is larger than it should be. Not kept.")
                    digest.update(chunk)
                    output.write(chunk)
    except (OSError, urllib.error.URLError) as exc:
        raise DownloadError(f"{item.name} couldn't be downloaded: {exc}") from exc
    if digest.hexdigest() != item.sha256:
        raise DownloadError(
            f"{item.name} didn't match its SHA-256, so it wasn't kept. Expected {item.sha256}, "
            f"got {digest.hexdigest()}."
        )


def _take_member(archive: Path, item: File, target: Path) -> None:
    """Read one named file out of an archive. Nothing in it can choose where anything goes."""
    try:
        with tarfile.open(archive, "r:gz") as packed:
            member = packed.getmember(item.member)
            source = packed.extractfile(member) if member.isfile() else None
            if source is None:
                raise DownloadError(f"{item.member} isn't a file in {item.name}'s release.")
            with target.open("wb") as output:
                shutil.copyfileobj(source, output, CHUNK)
    except (OSError, KeyError, tarfile.TarError) as exc:
        raise DownloadError(f"{item.name} couldn't be unpacked: {exc}") from exc


def _get_programs(tell: Callable[[str], None] | None) -> None:
    files = _PROGRAMS.get(_arch())
    if not files:
        raise DownloadError(f"There's no Kubernetes download for this processor ({_arch()}).")
    final = programs_dir()
    final.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=final.parent, prefix=".partial-") as work:
        folder = Path(work)
        for item in files:
            target = folder / item.name
            if item.member:
                archive = folder / f"{item.name}.tar.gz"
                _fetch(item, archive, tell)
                _take_member(archive, item, target)
                archive.unlink()
            else:
                _fetch(item, target, tell)
            target.chmod(0o755)
        shutil.rmtree(final, ignore_errors=True)
        folder.rename(final)
        folder.mkdir()  # So TemporaryDirectory has something to clean up.
    final.chmod(0o700)
    _drop_older_versions(final)


def _drop_older_versions(keep: Path) -> None:
    for path in keep.parent.glob(f"kubernetes-*-{_arch()}"):
        if path != keep:
            shutil.rmtree(path, ignore_errors=True)


def get(subject: str, tell: Callable[[str], None] | None = None) -> None:
    """Fetch what a subject needs. Only ever called after a person has agreed."""
    if subject == "docker":
        from athena.tools.games import containers

        containers.fetch_image(tell)
    else:
        _get_programs(tell)


def remove(subject: str) -> None:
    if subject == "docker":
        image_file().unlink(missing_ok=True)
    else:
        shutil.rmtree(programs_dir(), ignore_errors=True)
