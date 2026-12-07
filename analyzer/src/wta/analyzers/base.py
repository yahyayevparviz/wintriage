"""Analyzer context and registry."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from wta.case import Case
from wta.model import AnalysisResult, Section, Severity
from wta.rules import RuleSet


@dataclass
class Options:
    ez_dir: Path | None = None
    max_events_per_log: int = 300_000
    evtx: bool = True
    recent_days: int = 30
    brute_force_threshold: int = 10
    brute_force_window_min: int = 10


@dataclass
class Context:
    case: Case
    rules: RuleSet
    result: AnalysisResult
    options: Options
    suppressed: int = 0
    _produced: int = field(default=0, repr=False)

    def hit(self, rule_id: str, evidence: str, source: str = "", time: datetime | None = None,
            severity: Severity | None = None, dedupe: str | None = None, extra: str = "") -> None:
        f = self.rules.finding(rule_id, evidence, source=source, time=time, severity=severity, extra=extra)
        if self.rules.is_allowed(f):
            self.suppressed += 1
            return
        before = len(self.result.findings)
        added = self.result.add(f, dedupe)
        if len(self.result.findings) > before:
            self._produced += 1
            if added.time:
                self.result.add_event(added.time, added.rule_id, f"{added.title}: {added.evidence[:160]}", added.severity)

    def cmd_hits(self, text: str, source: str, context: str, time: datetime | None = None,
                 base_severity: Severity | None = None) -> int:
        """Applies command-line rules to text; returns the number of matches."""
        n = 0
        for cr, matched in self.rules.match_cmdline(text):
            sev = cr.rule.severity
            if base_severity and base_severity > sev:
                sev = base_severity
            self.hit(cr.rule.id, f"{context}: {self.rules.decorated_cmd(text)}", source=source, time=time,
                     severity=sev, dedupe=f"{context}|{text}", extra=f"Matched: '{matched[:120]}'.")
            n += 1
        return n

    def section(self, key: str, title: str, columns: list[str], rows: list[list[object]], description: str = "",
                max_rows: int = 500) -> None:
        if rows:
            self.result.sections.append(Section(key, title, columns, [[("" if c is None else str(c)) for c in r] for r in rows],
                                                description, max_rows))


AnalyzerFunc = Callable[[Context], str | None]


@dataclass(frozen=True)
class Analyzer:
    name: str
    title: str
    func: AnalyzerFunc


REGISTRY: list[Analyzer] = []


def analyzer(name: str, title: str) -> Callable[[AnalyzerFunc], AnalyzerFunc]:
    def deco(func: AnalyzerFunc) -> AnalyzerFunc:
        REGISTRY.append(Analyzer(name, title, func))
        return func

    return deco
