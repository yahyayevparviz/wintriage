"""User activity: PowerShell history, browser history/downloads, Recycle Bin."""

from __future__ import annotations

import sqlite3
import struct
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlparse

from wta.analyzers.base import Context, analyzer
from wta.model import Severity
from wta.util import from_filetime, from_unix_us, from_webkit, fmt_time, is_ip_literal, win_basename

CHROMIUM = {
    "Chrome": "AppData/Local/Google/Chrome/User Data/*/History",
    "Edge": "AppData/Local/Microsoft/Edge/User Data/*/History",
    "Brave": "AppData/Local/BraveSoftware/Brave-Browser/User Data/*/History",
}
FIREFOX = "AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite"


# --------------------------------------------------------------------------- PowerShell history

@analyzer("powershell_history", "PowerShell (PSReadLine) history")
def run_psreadline(ctx: Context) -> str | None:
    files = ctx.case.find("Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/*.txt")
    if not files:
        return "no PSReadLine history collected"
    flagged_rows, recent_rows = [], []
    total = 0
    for f in files:
        user = f.relative_to(ctx.case.root).parts[1]
        lines = f.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        total += len(lines)
        src = ctx.case.rel(f)
        for i, line in enumerate(lines, 1):
            if not line.strip():
                continue
            if ctx.cmd_hits(line, f"{src}:{i}", f"{user} history line {i}"):
                flagged_rows.append([user, i, line[:500]])
        for i, line in list(enumerate(lines, 1))[-40:]:
            recent_rows.append([user, i, line[:500]])
    ctx.section("ps_flagged", "Flagged PowerShell history lines", ["User", "Line", "Command"], flagged_rows,
                "PSReadLine has no timestamps; line numbers give the order.")
    ctx.section("ps_recent", "Last 40 PowerShell commands per user", ["User", "Line", "Command"], recent_rows)
    return f"{len(files)} history files, {total} lines"


# --------------------------------------------------------------------------- browsers

def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _domain_match(host: str, url: str, entries: list[str]) -> str | None:
    u = url.lower()
    for e in entries:
        e = e.lower()
        if "/" in e:
            if e in u:
                return e
        elif host == e or host.endswith("." + e):
            return e
    return None


def _query(db: Path, sql: str, fallback: str | None = None) -> list[tuple]:
    # db is a private temp copy (with -wal/-journal), so a normal connection is safe and lets SQLite replay the WAL
    con = sqlite3.connect(str(db))
    try:
        try:
            return con.execute(sql).fetchall()
        except sqlite3.OperationalError:
            if fallback:
                return con.execute(fallback).fetchall()
            raise
    finally:
        con.close()


@analyzer("browsers", "Browser history and downloads")
def run_browsers(ctx: Context) -> str | None:
    lists = ctx.rules.lists
    risky = tuple(e.lower() for e in lists["risky_download_extensions"])
    sus = lists["suspicious_domains"]
    downloads, visits_flagged = [], []
    domains: Counter[str] = Counter()
    notes = []
    dbs: list[tuple[str, str, Path]] = []
    for browser, pat in CHROMIUM.items():
        dbs += [(browser, "chromium", p) for p in ctx.case.find("Users/*/" + pat)]
    dbs += [("Firefox", "firefox", p) for p in ctx.case.find("Users/*/" + FIREFOX)]
    if not dbs:
        return "no browser databases collected"

    with tempfile.TemporaryDirectory(prefix="wta_db_") as td:
        for n, (browser, kind, path) in enumerate(dbs):
            user = path.relative_to(ctx.case.root).parts[1]
            src = ctx.case.rel(path)
            work = Path(td) / str(n)
            work.mkdir()
            copy = ctx.case.copy_to_temp(path, work)   # never open the evidence file itself
            try:
                if kind == "chromium":
                    urls = _query(copy, "SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 20000")
                    dls = _query(copy,
                                 "SELECT d.target_path, d.start_time, d.total_bytes, d.mime_type, "
                                 "(SELECT url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY chain_index DESC LIMIT 1), "
                                 "d.referrer FROM downloads d",
                                 "SELECT d.target_path, d.start_time, d.total_bytes, '', "
                                 "(SELECT url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY chain_index DESC LIMIT 1), '' "
                                 "FROM downloads d")
                    visits = [(u, t, c, from_webkit(ts)) for u, t, c, ts in urls]
                    dl = [(tp or "", from_webkit(st), tb, mt or "", url or "", ref or "") for tp, st, tb, mt, url, ref in dls]
                else:
                    urls = _query(copy, "SELECT url, title, visit_count, last_visit_date FROM moz_places "
                                        "ORDER BY last_visit_date DESC LIMIT 20000")
                    dls = _query(copy, "SELECT p.url, a.content, a.dateAdded FROM moz_annos a "
                                       "JOIN moz_anno_attributes n ON a.anno_attribute_id = n.id "
                                       "JOIN moz_places p ON p.id = a.place_id WHERE n.name = 'downloads/destinationFileURI'")
                    visits = [(u, t, c, from_unix_us(ts)) for u, t, c, ts in urls]
                    dl = [(unquote((content or "").replace("file:///", "")).replace("/", "\\"), from_unix_us(ts), None, "", url or "", "")
                          for url, content, ts in dls]
            except sqlite3.DatabaseError as exc:
                notes.append(f"{src}: {exc}")
                continue

            for url, title, count, t in visits:
                host = _host(url or "")
                if host:
                    domains[host] += 1
                hit = _domain_match(host, url or "", sus)
                if hit:
                    ctx.hit("BRW-003", f"{user}/{browser}: {url} ({title or ''})", src, t, dedupe=f"{user}|{host}")
                    visits_flagged.append([fmt_time(t), user, browser, url, title, count, hit])

            for target, t, size, mime, url, ref in dl:
                name = win_basename(target)
                host = _host(url)
                ev = f"{user}/{browser}: {target} <- {url}"
                if host and (is_ip_literal(host) or _domain_match(host, url, sus)):
                    ctx.hit("BRW-002", ev, src, t, dedupe=f"{target}|{url}")
                elif name.endswith(risky):
                    ctx.hit("BRW-001", ev, src, t, dedupe=f"{target}|{url}")
                ctx.result.add_event(t, "download", f"{user} downloaded {name or target} from {host or url}",
                                     Severity.LOW if name.endswith(risky) else None)
                downloads.append([fmt_time(t), user, browser, target, url, size, mime, ref])

    downloads.sort(key=lambda r: r[0], reverse=True)
    visits_flagged.sort(key=lambda r: r[0], reverse=True)
    ctx.section("downloads", "Browser downloads", ["Time (UTC)", "User", "Browser", "Saved as", "URL", "Bytes", "MIME", "Referrer"], downloads)
    ctx.section("visits_flagged", "Visits to tunnelling / paste / file-sharing services",
                ["Last visit (UTC)", "User", "Browser", "URL", "Title", "Visits", "Matched"], visits_flagged)
    ctx.section("top_domains", "Most visited domains", ["Domain", "URLs"], [[d, c] for d, c in domains.most_common(30)])
    return f"{len(dbs)} databases" + (f"; errors: {'; '.join(notes)}" if notes else "")


# --------------------------------------------------------------------------- recycle bin

def parse_recycle_i(raw: bytes) -> tuple[str, int, object] | None:
    """Parses a $I file (Vista/7 v1, Win10+ v2). Returns (original path, size, deletion time) or None."""
    if len(raw) < 24:
        return None
    version, size, ft = struct.unpack_from("<qqq", raw, 0)
    if version == 1 and len(raw) >= 24 + 520:
        name = raw[24:24 + 520].decode("utf-16-le", errors="replace").split("\x00", 1)[0]
    elif version == 2 and len(raw) >= 28:
        (nchars,) = struct.unpack_from("<i", raw, 24)
        if nchars <= 0 or nchars > 32768 or 28 + nchars * 2 > len(raw):
            return None
        name = raw[28:28 + nchars * 2].decode("utf-16-le", errors="replace").rstrip("\x00")
    else:
        return None
    return name, size, from_filetime(ft)


@analyzer("recycle_bin", "Recycle Bin")
def run_recycle(ctx: Context) -> str | None:
    files = ctx.case.find("Disk/*/$Recycle.Bin/*/$I*")
    if not files:
        return "no $I files collected"
    sid_names = {str(p.get("sid")): str(p.get("name")) for p in ctx.case.host_info.get("user_profiles", []) or [] if isinstance(p, dict)}
    interest = tuple(ctx.rules.lists["deleted_file_interest_extensions"])
    rows = []
    for f in files:
        parsed = parse_recycle_i(f.read_bytes()[:70000])
        if not parsed:
            continue
        name, size, t = parsed
        sid = f.parent.name
        user = sid_names.get(sid, sid)
        rows.append([fmt_time(t), user, name, size, f.name])
        ctx.result.add_event(t, "recycle", f"{user} deleted {name}")
        if name.lower().endswith(interest):
            ctx.hit("RB-001", f"{user}: {name} ({size} bytes)", ctx.case.rel(f), t)
    rows.sort(key=lambda r: r[0], reverse=True)
    ctx.section("recycle", "Recycle Bin deletions", ["Deleted (UTC)", "User", "Original path", "Size", "$I file"], rows)
    return f"{len(rows)} deleted items"
