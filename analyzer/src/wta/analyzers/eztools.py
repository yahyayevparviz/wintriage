"""Optional ingest of Eric Zimmerman tool CSV output (PECmd, AmcacheParser, AppCompatCacheParser).

Run the tools on the WinTriage case (see collector/docs/TESTING.md 4.2) and pass the output folder with --ez-dir.
Column names are matched case-insensitively with alternatives, so minor version differences are tolerated.
"""

from __future__ import annotations

import re
from pathlib import Path

from wta.analyzers.base import Context, analyzer
from wta.model import Severity
from wta.util import fmt_time, parse_time, read_csv, win_basename


def col(row: dict[str, str], *names: str) -> str:
    low = {k.lower(): v for k, v in row.items()}
    for n in names:
        v = low.get(n.lower())
        if v:
            return v
    return ""


def _strip_volume(path: str) -> str:
    """PECmd paths look like \\VOLUME{01d...-1a2b3c}\\USERS\\BOB\\...; turn them into C:-less paths."""
    return re.sub(r"^\\?VOLUME\{[^}]*\}", "", path or "", flags=re.IGNORECASE)


def _check(ctx: Context, name: str, path: str, source: str, time, what: str, low_conf: bool = False) -> bool:
    flagged = False
    tool = ctx.rules.name_in(path or name, "attacker_tools")
    if tool:
        ctx.hit("EZ-001", f"{what}: {path or name} (matches '{tool}')", source, time, dedupe=f"{what}|{(path or name).lower()}")
        flagged = True
    if path and ctx.rules.is_user_writable(path):
        ctx.hit("EZ-002", f"{what}: {path}", source, time, severity=Severity.LOW if low_conf else None,
                dedupe=f"{what}|{path.lower()}")
        flagged = True
    return flagged


@analyzer("eztools", "Execution artifacts (EZ Tools CSV: Prefetch, Amcache, ShimCache)")
def run(ctx: Context) -> str | None:
    if not ctx.options.ez_dir:
        return "not used (pass --ez-dir with PECmd/AmcacheParser/AppCompatCacheParser CSV output)"
    root = Path(ctx.options.ez_dir)
    csvs = sorted(root.rglob("*.csv"))
    rows, done = [], []

    pe = [p for p in csvs if "pecmd" in p.name.lower() and "timeline" not in p.name.lower()]
    for p in pe:
        for r in read_csv(p):
            exe = col(r, "ExecutableName")
            loaded = col(r, "FilesLoaded")
            full = next((_strip_volume(x.strip()) for x in loaded.split(",") if x.strip().lower().endswith("\\" + exe.lower())), "")
            t = parse_time(col(r, "LastRun"))
            if _check(ctx, exe, full, p.name, t, "Prefetch"):
                rows.append([fmt_time(t), "Prefetch", full or exe, col(r, "RunCount"), ""])
            ctx.result.add_event(t, "prefetch", f"{exe} last run (run count {col(r, 'RunCount')})")
    if pe:
        done.append(f"PECmd {len(pe)}")

    am = [p for p in csvs if "amcache" in p.name.lower() and "fileentries" in p.name.lower()]
    for p in am:
        for r in read_csv(p):
            path = col(r, "FullPath", "Path")
            t = parse_time(col(r, "FileKeyLastWriteTimestamp", "KeyLastWriteTimestamp", "FileIDLastWriteTimestamp"))
            if _check(ctx, win_basename(path), path, p.name, t, "Amcache"):
                rows.append([fmt_time(t), "Amcache", path, "", col(r, "SHA1")])
    if am:
        done.append(f"Amcache {len(am)}")

    sc = [p for p in csvs if "appcompatcache" in p.name.lower()]
    for p in sc:
        for r in read_csv(p):
            path = col(r, "Path")
            t = parse_time(col(r, "LastModifiedTimeUTC", "LastModifiedTime"))
            if _check(ctx, win_basename(path), path, p.name, t, "ShimCache", low_conf=True):
                rows.append([fmt_time(t), "ShimCache", path, col(r, "Executed"), ""])
    if sc:
        done.append(f"ShimCache {len(sc)}")

    rows.sort(key=lambda r: r[0], reverse=True)
    ctx.section("execution_flagged", "Flagged execution artifacts", ["Time (UTC)", "Artifact", "Path", "Run count / executed", "SHA1"], rows,
                "ShimCache presence alone does not prove execution on Windows 10+.")
    return ", ".join(done) if done else "no recognised EZ Tools CSV files in --ez-dir"
