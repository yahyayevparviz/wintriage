"""Core data model: findings, timeline events, report sections and the analysis result container."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):
    INFO = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str | int | Severity) -> Severity:
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(value)
        return cls[str(value).strip().upper()]


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    evidence: str
    source: str = ""
    attack: tuple[str, ...] = ()
    recommendation: str = ""
    time: datetime | None = None
    count: int = 1

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "category": self.category,
            "description": self.description,
            "evidence": self.evidence,
            "source": self.source,
            "attack": list(self.attack),
            "recommendation": self.recommendation,
            "time": self.time.isoformat() if self.time else None,
            "count": self.count,
        }


@dataclass
class TimelineEvent:
    time: datetime
    source: str
    description: str
    severity: Severity | None = None


@dataclass
class Section:
    """A table shown in the report's detail area."""

    key: str
    title: str
    columns: list[str]
    rows: list[list[str]]
    description: str = ""
    max_rows: int = 500


@dataclass
class AnalyzerStatus:
    name: str
    ran: bool
    note: str = ""
    findings: int = 0


@dataclass
class AnalysisResult:
    findings: list[Finding] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    statuses: list[AnalyzerStatus] = field(default_factory=list)
    meta: dict = field(default_factory=dict)
    _index: dict[tuple[str, str], Finding] = field(default_factory=dict, repr=False)

    def add(self, finding: Finding, dedupe_key: str | None = None) -> Finding:
        """Adds a finding; identical (rule, key) pairs are merged and counted instead of repeated."""
        key = (finding.rule_id, dedupe_key if dedupe_key is not None else finding.evidence)
        existing = self._index.get(key)
        if existing is not None:
            existing.count += finding.count
            if finding.time and (existing.time is None or finding.time < existing.time):
                existing.time = finding.time
            return existing
        self._index[key] = finding
        self.findings.append(finding)
        return finding

    def add_event(self, time: datetime | None, source: str, description: str, severity: Severity | None = None) -> None:
        if time is not None:
            self.timeline.append(TimelineEvent(time, source, description, severity))

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-int(f.severity), f.category, f.rule_id, f.evidence))

    def counts(self) -> dict[str, int]:
        out = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            out[f.severity.label] += 1
        return out

    def verdict(self) -> tuple[str, str]:
        """(short verdict, css class). Deliberately conservative wording: this is automated triage."""
        c = self.counts()
        if c["critical"] > 0 or c["high"] >= 3:
            return "Compromise indicators found - escalate", "critical"
        if c["high"] > 0 or c["medium"] >= 3:
            return "Suspicious activity - analyst review required", "high"
        if c["medium"] > 0 or c["low"] > 0:
            return "Minor anomalies - review recommended", "medium"
        return "No indicators matched by the rule set", "info"
