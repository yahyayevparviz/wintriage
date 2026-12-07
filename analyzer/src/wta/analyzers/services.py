"""Services and kernel drivers."""

from __future__ import annotations

from wta.analyzers.base import Context, analyzer
from wta.util import norm_win_path, truthy, win_basename

SVC = r"Volatile\services.csv"
SVC_REG = r"Volatile\services_registry.csv"
DRV = r"Volatile\drivers.csv"
SYS_DIRS = ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\", "\\systemroot\\system32\\")
NOT_VALID = {"notsigned", "hashmismatch", "nottrusted", "unknownerror", "incompatible"}


def _in_system_dir(path: str) -> bool:
    return norm_win_path(path).startswith(SYS_DIRS)


@analyzer("services", "Services and drivers")
def run(ctx: Context) -> str | None:
    case = ctx.case
    interp = set(ctx.rules.lists["script_interpreters"])
    services = case.csv("Volatile/services.csv")
    table = []
    for s in services:
        name = s.get("name", "")
        image = s.get("image_path", "")
        pn = s.get("path_name", "")
        dll = s.get("service_dll", "")
        ev = f"{name} ({s.get('display_name')}) [{s.get('state')}/{s.get('start_mode')}] as {s.get('account')}: {pn}"
        before = len(ctx.result.findings)
        if image and ctx.rules.is_user_writable(image):
            ctx.hit("SVC-001", ev, SVC, dedupe=name)
        if image and (s.get("sig_status") or "").lower() in NOT_VALID and not norm_win_path(image).startswith("\\windows\\"):
            ctx.hit("SVC-002", f"{ev} signature={s.get('sig_status')}", SVC, dedupe=name)
        if dll:
            if not _in_system_dir(dll):
                ctx.hit("SVC-003", f"{name}: ServiceDll={dll}", SVC, dedupe=name)
            if (s.get("dll_sig_status") or "").lower() in NOT_VALID:
                ctx.hit("SVC-002", f"{name}: ServiceDll={dll} signature={s.get('dll_sig_status')}", SVC, dedupe=name + "|dll")
        if win_basename(image) in interp or "%comspec%" in pn.lower():
            ctx.hit("SVC-006", ev, SVC, dedupe=name)
        ctx.cmd_hits(pn, SVC, f"service {name}")
        if truthy(s.get("unquoted_with_space")):
            ctx.hit("SVC-005", ev, SVC, dedupe=name)
        tool = ctx.rules.name_in(image or name, "remote_access_tools") or ctx.rules.name_in(name, "remote_access_tools")
        if tool:
            ctx.hit("SW-001", f"service {name}: {image} (matches '{tool}')", SVC, dedupe=tool.lower())
        flagged = len(ctx.result.findings) > before
        if flagged or "microsoft" not in (s.get("signer") or "").lower():
            table.append([name, s.get("display_name"), s.get("state"), s.get("start_mode"), s.get("account"), pn[:250],
                          s.get("sig_status"), (s.get("signer") or "")[:70], dll, "yes" if flagged else ""])
    table.sort(key=lambda r: (r[-1] != "yes", str(r[0]).lower()))
    ctx.section("services", "Services (non-Microsoft signer or flagged)",
                ["Name", "Display name", "State", "Start", "Account", "Command", "Signature", "Signer", "ServiceDll", "Flagged"],
                table)

    hidden = []
    for r in case.csv("Volatile/services_registry.csv"):
        if not truthy(r.get("in_scm")) and r.get("image_path"):
            ctx.hit("SVC-004", f"{r.get('name')}: {r.get('image_path')} (type {r.get('type')}, start {r.get('start')})",
                    SVC_REG, dedupe=r.get("name"))
            hidden.append([r.get("name"), r.get("image_path"), r.get("type"), r.get("start"), r.get("object_name")])
    ctx.section("services_hidden", "Services in registry but not reported by the SCM",
                ["Name", "ImagePath", "Type", "Start", "Account"], hidden)

    drivers = case.csv("Volatile/drivers.csv")
    vuln = {v.lower() for v in ctx.rules.lists["vulnerable_drivers"]}
    drv_rows = []
    for d in drivers:
        path = d.get("path", "")
        sig = (d.get("sig_status") or "").lower()
        ev = f"{d.get('name')} [{d.get('state')}] {path} signature={d.get('sig_status')} signer={d.get('signer')}"
        before = len(ctx.result.findings)
        if path and ctx.rules.is_user_writable(path):
            ctx.hit("DRV-003", ev, DRV, dedupe=path.lower())
        if sig in NOT_VALID:
            ctx.hit("DRV-001", ev, DRV, dedupe=path.lower() or d.get("name"))
        if win_basename(path) in vuln:
            ctx.hit("DRV-002", ev, DRV, dedupe=win_basename(path))
        if len(ctx.result.findings) > before:
            drv_rows.append([d.get("name"), d.get("state"), path, d.get("sig_status"), d.get("signer"), d.get("sha256")])
    ctx.section("drivers_flagged", "Flagged drivers", ["Name", "State", "Path", "Signature", "Signer", "SHA256"], drv_rows)
    return f"{len(services)} services, {len(drivers)} drivers"
