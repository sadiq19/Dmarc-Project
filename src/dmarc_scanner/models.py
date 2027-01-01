from dataclasses import dataclass, field
from typing import Literal

from .advice import ADVICE, RULES

Severity = Literal["info", "low", "medium", "high"]
State = Literal["found", "missing", "invalid", "unknown"]


@dataclass(frozen=True)
class Finding:
    severity: Severity
    code: str
    message: str

    def to_dict(self) -> dict:
        return {
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
            "rule": RULES[self.code],
            "advice": ADVICE[self.code],
        }


@dataclass
class CheckResult:
    """status says how good the record is. state says what DNS told us."""

    status: Literal["pass", "warning", "fail", "not_checked"]
    record: str | None = None
    findings: list[Finding] = field(default_factory=list)
    state: State | None = None
    lookup_failed: bool = False

    def __post_init__(self):
        if self.state is None:
            self.state = {"fail": "missing", "not_checked": "unknown"}.get(self.status, "found")

    def to_dict(self) -> dict:
        return {
            "state": self.state,
            "status": self.status,
            "record": self.record,
            "findings": [finding.to_dict() for finding in self.findings],
        }


def unknown(code: str, error: Exception, record: str | None = None) -> CheckResult:
    """The lookup failed, so nothing can be said about the record."""
    return CheckResult("not_checked", record, [Finding("info", code, f"{error}. The status is unknown.")],
                       lookup_failed=True)
