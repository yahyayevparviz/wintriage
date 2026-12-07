"""Command line: wta analyze <case> | wta rules."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from wta import __version__
from wta.analyzers import Options
from wta.case import Case, CaseError
from wta.engine import analyze
from wta.model import Severity
from wta.report import render_html, to_csv, to_json
from wta.rules import ATTACK_NAMES, RuleSet

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"}
RESET = "\033[0m"


def _color(text: str, sev: str, enabled: bool) -> str:
    return f"{COLORS[sev]}{text}{RESET}" if enabled else text


def cmd_analyze(args: argparse.Namespace) -> int:
    inp = Path(args.input)
    rules = RuleSet.load(Path(args.allowlist) if args.allowlist else None)
    opts = Options(ez_dir=Path(args.ez_dir) if args.ez_dir else None, max_events_per_log=args.max_events, evtx=not args.no_evtx,
                   recent_days=args.recent_days, brute_force_threshold=args.brute_force)
    try:
        case = Case.open(inp, max_extract_bytes=int(args.max_extract_gb * 1024**3), workdir=Path(args.workdir) if args.workdir else None)
    except (CaseError, OSError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    with case:
        print(f"[*] Case: {case.root.name}  host={case.hostname}")
        result = analyze(case, rules, opts)
        stem = re.sub(r"[^A-Za-z0-9._-]", "_", case.root.name)
        out = Path(args.output) if args.output else Path.cwd() / f"{stem}_analysis.html"
        out.write_text(render_html(case, result), encoding="utf-8")
        if args.json:
            Path(args.json).write_text(to_json(case, result), encoding="utf-8")
        if args.csv:
            Path(args.csv).write_text(to_csv(result), encoding="utf-8", newline="")

    color = sys.stdout.isatty() and not args.no_color
    verdict, _ = result.verdict()
    counts = result.counts()
    print("[*] " + "  ".join(_color(f"{k}:{v}", k, color and v > 0) for k, v in counts.items()))
    for st in result.statuses:
        mark = "ok " if st.ran else "ERR"
        print(f"    [{mark}] {st.name}: {st.note}")
    for f in result.sorted_findings()[: args.top]:
        print("    " + _color(f"{f.severity.label.upper():8}", f.severity.label, color) + f" {f.rule_id:9} {f.title} :: {f.evidence[:110]}")
    print(f"[+] Verdict : {verdict}")
    print(f"[+] Report  : {out}")
    if args.json:
        print(f"[+] JSON    : {args.json}")
    if args.csv:
        print(f"[+] CSV     : {args.csv}")
    if args.fail_on:
        threshold = Severity.parse(args.fail_on)
        if any(f.severity >= threshold for f in result.findings):
            return 3
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    from wta.demo import build_case, build_ez_dir

    out = Path(args.outdir)
    if out.exists() and any(out.iterdir()):
        print(f"[!] {out} is not empty", file=sys.stderr)
        return 1
    out.mkdir(parents=True, exist_ok=True)
    case_dir = build_case(out)
    ez = build_ez_dir(out)
    print(f"[*] Synthetic case written to {case_dir} (fictitious data, RFC 5737 IPs)")
    return cmd_analyze(build_parser().parse_args(
        ["analyze", str(case_dir), "--ez-dir", str(ez), "-o", str(out / "demo_report.html"), "--json", str(out / "demo_findings.json"),
         "--top", "10"] + (["--no-color"] if args.no_color else [])))


def cmd_rules(args: argparse.Namespace) -> int:
    rules = RuleSet.load()
    items = sorted(rules.rules.values(), key=lambda r: r.id)
    if args.format == "md":
        print("| Rule | Severity | Category | Title | ATT&CK |\n|---|---|---|---|---|")
        for r in items:
            attack = ", ".join(f"{t} {ATTACK_NAMES.get(t, '')}".strip() for t in r.attack)
            print(f"| {r.id} | {r.severity.label} | {r.category} | {r.title} | {attack} |")
    else:
        for r in items:
            print(f"{r.id:9} {r.severity.label:8} {r.category:22} {r.title}  [{', '.join(r.attack)}]")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wta", description="Analyze a WinTriage evidence package and produce an HTML report.")
    p.add_argument("--version", action="version", version=f"wintriage-analyzer {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="analyze a case folder or ZIP")
    a.add_argument("input", help="WinTriage case folder or .zip (a .zip.sha256 next to it is verified)")
    a.add_argument("-o", "--output", help="HTML report path (default: ./<case>_analysis.html)")
    a.add_argument("--json", help="also write findings/timeline/sections as JSON")
    a.add_argument("--csv", help="also write findings as CSV")
    a.add_argument("--ez-dir", help="folder with EZ Tools CSV output (EvtxECmd, PECmd, AmcacheParser, AppCompatCacheParser)")
    a.add_argument("--no-evtx", action="store_true", help="skip event log analysis")
    a.add_argument("--max-events", type=int, default=300_000, help="max events read per log (default 300000)")
    a.add_argument("--recent-days", type=int, default=30, help="window for 'recent' accounts/software (default 30)")
    a.add_argument("--brute-force", type=int, default=10, help="failed logons per source in 10 min that count as brute force")
    a.add_argument("--allowlist", help="extra allowlist JSON ({'entries':[{'rule':'RUN-*','match':'regex'}]})")
    a.add_argument("--max-extract-gb", type=float, default=64, help="refuse ZIPs that extract to more than this (default 64)")
    a.add_argument("--workdir", help="where to extract ZIPs (default: system temp)")
    a.add_argument("--top", type=int, default=15, help="findings printed to the console")
    a.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit code 3 if a finding at/above this severity exists")
    a.add_argument("--no-color", action="store_true")
    a.set_defaults(func=cmd_analyze)

    d = sub.add_parser("demo", help="build a synthetic compromised case and analyze it (sample report)")
    d.add_argument("outdir", help="empty output folder")
    d.add_argument("--no-color", action="store_true")
    d.set_defaults(func=cmd_demo)

    r = sub.add_parser("rules", help="list detection rules")
    r.add_argument("--format", choices=["text", "md"], default="text")
    r.set_defaults(func=cmd_rules)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
