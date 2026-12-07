"""Small helpers: time conversion, IP classification, CSV reading, Windows path handling."""

from __future__ import annotations

import base64
import binascii
import csv
import ipaddress
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
_ISO_FRACTION = re.compile(r"^(?P<base>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.(?P<frac>\d+))?(?P<tz>Z|[+-]\d{2}:?\d{2})?$")

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


def parse_time(value: object) -> datetime | None:
    """Parses ISO 8601 (any fraction length, 'Z' or offset) and 'YYYY-MM-DD HH:MM:SS'. Naive = UTC."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    s = str(value).strip()
    if not s:
        return None
    m = _ISO_FRACTION.match(s)
    if not m:
        return None
    frac = (m.group("frac") or "")[:6].ljust(6, "0")
    tz = m.group("tz") or "+00:00"
    if tz == "Z":
        tz = "+00:00"
    elif ":" not in tz:
        tz = tz[:3] + ":" + tz[3:]
    try:
        dt = datetime.fromisoformat(f"{m.group('base').replace(' ', 'T')}.{frac}{tz}")
    except ValueError:
        return None
    return dt.astimezone(UTC)


def from_filetime(value: int) -> datetime | None:
    if not value or value <= 0 or value > 2650467743999999999:
        return None
    return FILETIME_EPOCH + timedelta(microseconds=value // 10)


def from_webkit(value: object) -> datetime | None:
    """Chromium timestamps: microseconds since 1601-01-01."""
    try:
        v = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if v <= 0:
        return None
    try:
        return FILETIME_EPOCH + timedelta(microseconds=v)
    except OverflowError:
        return None


def from_unix_us(value: object) -> datetime | None:
    """Firefox timestamps: microseconds since 1970-01-01."""
    try:
        v = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if v <= 0:
        return None
    try:
        return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=v)
    except OverflowError:
        return None


def fmt_time(dt: datetime | None) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ") if dt else ""


def truthy(value: object) -> bool:
    return str(value).strip().lower() in {"true", "1", "yes", "y"}


def clean_ip(value: str) -> str:
    s = (value or "").strip().strip("[]")
    if "%" in s:
        s = s.split("%", 1)[0]
    if s.lower().startswith("::ffff:") and "." in s:
        s = s[7:]
    return s


_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8",
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32", "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8")]


def is_external_ip(value: str) -> bool:
    """True for any address outside private/loopback/link-local/multicast/reserved space.
    (Documentation ranges such as 203.0.113.0/24 count as external, unlike ipaddress.is_global.)"""
    try:
        ip = ipaddress.ip_address(clean_ip(value))
    except ValueError:
        return False
    return not any(ip.version == n.version and ip in n for n in _INTERNAL_NETS)


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(clean_ip(host))
        return True
    except ValueError:
        return False


def read_csv(path: Path) -> list[dict[str, str]]:
    """Reads a CSV written by PowerShell (UTF-8 with or without BOM). Undecodable bytes are replaced."""
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        return [{(k or "").strip(): (v if v is not None else "") for k, v in row.items()} for row in reader]


def norm_win_path(path: str) -> str:
    """Lower-case Windows path without drive letter / \\\\?\\ prefix, for comparisons."""
    p = (path or "").strip().strip('"').replace("/", "\\").lower()
    if p.startswith("\\\\?\\"):
        p = p[4:]
    if p.startswith("\\??\\"):
        p = p[4:]
    if len(p) >= 2 and p[1] == ":":
        p = p[2:]
    return p


def win_basename(path: str) -> str:
    p = (path or "").strip().strip('"').replace("/", "\\")
    return p.rsplit("\\", 1)[-1].lower()


def decode_powershell_b64(blob: str) -> str | None:
    """Decodes a PowerShell -EncodedCommand payload (base64 of UTF-16LE)."""
    s = re.sub(r"\s+", "", blob or "")
    if len(s) < 8:
        return None
    s += "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(s, validate=False)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return text if text and printable / len(text) > 0.9 else None


def levenshtein(a: str, b: str, limit: int = 3) -> int:
    """Optimal-string-alignment (Damerau) distance: a swap of two adjacent letters (scvhost/svchost) costs 1."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def shorten(text: str, limit: int = 400) -> str:
    t = (text or "").replace("\r", " ").replace("\n", " ")
    return t if len(t) <= limit else t[: limit - 3] + "..."
