from dataclasses import asdict, dataclass, field
from typing import Literal


Severity = Literal["info", "low", "medium", "high"]


@dataclass(frozen=True)
class Finding:
    severity: Severity
    code: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CheckResult:
    status: Literal["pass", "warning", "fail", "not_checked"]
    record: str | None = None
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "record": self.record,
            "findings": [finding.to_dict() for finding in self.findings],
        }
