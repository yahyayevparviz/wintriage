"""Network state: external connections by risky processes, odd ports, listeners, DNS cache, port proxy, proxy."""

from __future__ import annotations

import re
from collections import Counter

from wta.analyzers.base import Context, analyzer
from wta.util import is_external_ip, parse_time, truthy

TCP = r"Volatile\network\tcp_connections.csv"


@analyzer("network", "Network connections, DNS cache and proxies")
def run(ctx: Context) -> str | None:
    case = ctx.case
    lists = ctx.rules.lists
    procs = {r.get("pid", ""): r for r in case.csv("Volatile/processes.csv")}
    net_lolbins = set(lists["network_lolbins"])
    ports = {int(p) for p in lists["suspicious_ports"]}
    tcp = case.csv("Volatile/network/tcp_connections.csv")

    ext_rows = []
    remote_hosts: Counter[str] = Counter()
    for c in tcp:
        state = (c.get("state") or "").lower()
        pid = c.get("pid", "")
        p = procs.get(pid, {})
        pname = (c.get("process") or p.get("name") or "").lower()
        if not pname.endswith(".exe") and pname:
            pname += ".exe"
        path = p.get("path", "")
        sig = (p.get("sig_status") or "").lower()
        raddr, rport, lport = c.get("remote_address", ""), _int(c.get("remote_port")), _int(c.get("local_port"))
        t = parse_time(c.get("creation_utc"))
        ev = f"{pname or '?'} (PID {pid}) {c.get('local_address')}:{lport} -> {raddr}:{rport} [{c.get('state')}] {path}"

        if state == "established" and is_external_ip(raddr):
            remote_hosts[raddr] += 1
            ext_rows.append([pname, pid, path, f"{raddr}:{rport}", c.get("local_port"), c.get("creation_utc")])
            if pname in net_lolbins:
                ctx.hit("NET-001", ev, TCP, t)
            if path and ctx.rules.is_user_writable(path):
                ctx.hit("NET-002", ev + f" signature={p.get('sig_status')}", TCP, t)
            if rport in ports:
                ctx.hit("NET-003", ev, TCP, t)
        elif state == "listen":
            if lport in ports:
                ctx.hit("NET-003", ev, TCP, t)
            if c.get("local_address") in ("0.0.0.0", "::") and path and (
                    ctx.rules.is_user_writable(path) or sig in ("notsigned", "hashmismatch", "nottrusted")):
                ctx.hit("NET-004", ev + f" signature={p.get('sig_status')}", TCP, t)

    ctx.section("external_connections", "Established external connections",
                ["Process", "PID", "Image", "Remote", "Local port", "Created (UTC)"], ext_rows,
                "Connections to public IP addresses at collection time.")

    # DNS cache
    doms = [d.lower() for d in lists["suspicious_domains"]]
    dns_rows = []
    for d in case.csv("Volatile/network/dns_cache.csv"):
        name = (d.get("entry") or d.get("name") or "").lower().rstrip(".")
        hit = next((s for s in doms if "/" not in s and (name == s or name.endswith("." + s))), None)
        if hit:
            ctx.hit("NET-005", f"{name} -> {d.get('data')} (matches {hit})", r"Volatile\network\dns_cache.csv", dedupe=name)
            dns_rows.append([name, d.get("data"), d.get("type"), hit])
    ctx.section("dns_suspicious", "Suspicious DNS cache entries", ["Name", "Data", "Type", "Matched"], dns_rows)

    # netsh portproxy
    pp = case.text("Volatile/network/portproxy.txt") or ""
    for line in pp.splitlines():
        if re.match(r"^\s*[\d*.:a-fA-F]+\s+\d+\s+[\w.:\-]+\s+\d+\s*$", line):
            ctx.hit("NET-006", line.strip(), r"Volatile\network\portproxy.txt")

    # proxy settings
    proxies = {}
    for r in case.csv("Volatile/network/proxy_settings.csv"):
        proxies.setdefault((r.get("hive"), r.get("key")), {})[r.get("value", "").lower()] = r.get("data", "")
    for (hive, key), vals in proxies.items():
        if truthy(vals.get("proxyenable")) and vals.get("proxyserver"):
            ctx.hit("NET-007", f"{hive}: ProxyServer={vals['proxyserver']}", r"Volatile\network\proxy_settings.csv")
        if vals.get("autoconfigurl"):
            ctx.hit("NET-007", f"{hive}: AutoConfigURL={vals['autoconfigurl']}", r"Volatile\network\proxy_settings.csv")
    winhttp = case.text("Volatile/network/winhttp_proxy.txt") or ""
    m = re.search(r"Proxy Server\(s\)\s*:\s*(\S+)", winhttp)
    if m:
        ctx.hit("NET-007", f"WinHTTP proxy: {m.group(1)}", r"Volatile\network\winhttp_proxy.txt")

    top = [[h, n] for h, n in remote_hosts.most_common(25)]
    ctx.section("top_remote", "Top external endpoints", ["Remote IP", "Connections"], top)
    return f"{len(tcp)} TCP rows, {len(ext_rows)} external"


def _int(v: object) -> int:
    try:
        return int(str(v).strip())
    except ValueError:
        return -1

