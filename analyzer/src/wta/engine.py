"""Runs every registered analyzer with fault isolation."""

from __future__ import annotations

import traceback

from wta.analyzers import REGISTRY, Context, Options
from wta.case import Case
from wta.model import AnalysisResult, AnalyzerStatus
from wta.rules import RuleSet


def analyze(case: Case, rules: RuleSet, options: Options | None = None, only: set[str] | None = None) -> AnalysisResult:
    result = AnalysisResult()
    ctx = Context(case=case, rules=rules, result=result, options=options or Options())
    for a in REGISTRY:
        if only and a.name not in only:
            continue
        before = ctx._produced
        try:
            note = a.func(ctx)
            result.statuses.append(AnalyzerStatus(a.title, True, note or "", ctx._produced - before))
        except Exception as exc:  # noqa: BLE001 - one analyzer must never stop the others
            tb = traceback.format_exc(limit=3).strip().splitlines()[-1]
            result.statuses.append(AnalyzerStatus(a.title, False, f"error: {exc!r} ({tb})", ctx._produced - before))
    result.meta["suppressed"] = ctx.suppressed
    result.meta["missing_inputs"] = sorted(set(case.missing))
    result.timeline.sort(key=lambda e: e.time, reverse=True)
    return result
