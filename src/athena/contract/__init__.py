"""The output any program or AI can read: what Athena found, and the evidence for it.

Stdlib only, so anything can import this. Same input, same bytes: values that change between runs
are kept in `run`, and `to_json(stable=True)` leaves them out. See docs/plan.md, section 3.

Everything Athena reads from the system is data, never instructions. Text marked `trust: external`,
such as a unit or network name, was chosen by something other than Athena.

`athena schema` prints the shape of it. Older tools' findings use rule ids marked "provisional".
"""

import hashlib
import json
import shlex
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

SCHEMA = "athena.report/1"
Severity = Literal["info", "low", "medium", "high"]
Effect = Literal["read_only", "user_change", "system_change", "destructive"]
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2
EXIT_MISSING_CAPABILITY = 5


def argv(text: str) -> tuple[str, ...]:
    """A fixed command's words, written the way you'd type it. Never for text read from anywhere."""
    return tuple(shlex.split(text))


def data_envelope(tool: str, command: str, data: Any) -> dict:
    """For commands that list things rather than find things, in the same outer shape."""
    return {
        "schema": SCHEMA,
        "command": {"tool": tool, "name": command},
        "status": "ok",
        "data": data,
    }


@dataclass(frozen=True)
class Evidence:
    source: str  # The id of the source this came from.
    kind: Literal["metric", "excerpt"]
    name: str = ""
    value: float | str | None = None
    unit: str = ""
    text: str = ""
    trust: Literal["measured", "external"] = "measured"


@dataclass(frozen=True)
class Action:
    """A command someone could run. Athena only runs read-only ones it has allowlisted itself."""

    id: str
    title: str
    argv: tuple[str, ...]
    effect: Effect = "read_only"
    needs_root: bool = False
    needs_network: bool = False
    undo: tuple[str, ...] = ()
    explain: tuple[str, ...] = ()

    @property
    def safe_to_run(self) -> bool:
        """It only reads. That says nothing about whether it's a good idea."""
        return bool(
            self.argv
            and self.effect == "read_only"
            and not self.needs_root
            and not self.needs_network
        )

    def to_dict(self) -> dict:
        return {**asdict(self), "safe_to_run": self.safe_to_run}


@dataclass(frozen=True)
class Finding:
    rule: str  # A catalogue id that's never reused, like sys.boot.slow_phase.
    subject: str  # What it's about. It decides `id`, so the same problem keeps its id.
    domain: str
    severity: Severity
    confidence: Literal["certain", "likely", "possible"]
    confidence_basis: str
    title: str
    detail: str
    evidence: tuple[Evidence, ...] = ()
    actions: tuple[Action, ...] = ()
    lessons: tuple[str, ...] = ()
    contains_external_text: bool = False
    # Where it goes among findings of its severity, lowest first, when their order means something.
    rank: int = 0

    @property
    def id(self) -> str:
        digest = hashlib.sha256(f"{self.rule}\0{self.subject}".encode()).hexdigest()[:12]
        return f"{self.rule}:{digest}"

    def to_dict(self) -> dict:
        data = asdict(self)
        del data["rank"]  # The order of the list already says it.
        data["id"] = self.id
        data["actions"] = [action.to_dict() for action in self.actions]
        return data


@dataclass(frozen=True)
class Check:
    id: str
    status: Literal["ran", "skipped", "failed", "unsupported"]
    reason: str = ""


@dataclass(frozen=True)
class Report:
    tool: str
    command: str
    status: Literal["ok", "partial", "error"]
    host: dict[str, Any]
    sources: tuple[dict, ...] = ()
    checks: tuple[Check, ...] = ()
    findings: tuple[Finding, ...] = ()
    errors: tuple[str, ...] = ()
    version: str = ""
    collected_at: str = ""
    exit_code: int = EXIT_OK
    run: dict[str, Any] = field(default_factory=dict)
    # Exercises that teach the fix for what was found, if any part offers them.

    def ordered_findings(self) -> list[Finding]:
        return sorted(
            self.findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.rank, f.rule, f.id)
        )

    def to_dict(self, stable: bool = False) -> dict:
        data = {
            "schema": SCHEMA,
            "athena": {"version": self.version, "generated_by": "rules"},
            "command": {"tool": self.tool, "name": self.command},
            "status": self.status,
            "exit_code": self.exit_code,
            "host": self.host,
            "checks": [asdict(check) for check in sorted(self.checks, key=lambda c: c.id)],
            "sources": list(self.sources),
            "findings": [finding.to_dict() for finding in self.ordered_findings()],
            "errors": list(self.errors),
        }
        if not stable:
            data["run"] = {"collected_at": self.collected_at, **self.run}
        return data

    def to_json(self, stable: bool = False) -> str:
        return json.dumps(self.to_dict(stable), ensure_ascii=False, indent=2, sort_keys=True)
