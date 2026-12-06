"""Data shared by every module: severities, findings and the scan context."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Lower rank = more urgent. Used to sort findings."""
        return list(Severity).index(self)


@dataclass
class Finding:
    """One thing a module wants the user to know about.

    Every module returns findings in this shape, so the report, the JSON
    output and (later) the SIEM rules only need to understand one format.
    """

    module: str
    severity: Severity
    title: str
    target: str
    description: str = ""
    recommendation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class ScanContext:
    """State passed from module to module during one scan.

    Modules read what earlier modules found (for example the subdomains
    from crt.sh) and add their own discoveries for the modules after them.
    """

    domain: str
    subdomains: set[str] = field(default_factory=set)
    data: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    started: str = field(default_factory=utc_now)
