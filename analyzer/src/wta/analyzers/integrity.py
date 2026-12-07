"""Chain-of-custody checks: ZIP hash, per-file manifest hashes, collection failures."""

from __future__ import annotations

from wta.analyzers.base import Context, analyzer
from wta.case import sha256_file


@analyzer("integrity", "Evidence integrity & collection coverage")
def run(ctx: Context) -> str | None:
    case = ctx.case
    zc = case.zip_check
    if zc.status == "mismatch":
        ctx.hit("INT-004", f"{case.input_path.name}: expected {zc.expected}, actual {zc.actual}", source=case.input_path.name)

    if not case.manifest:
        return "manifest.csv missing - per-file hash verification skipped"

    verified = mismatched = missing = 0
    status_counts: dict[str, int] = {}
    failures = []
    for row in case.manifest:
        st = row.get("status", "")
        status_counts[st] = status_counts.get(st, 0) + 1
        if st in ("failed", "timeout"):
            failures.append([row.get("artifact_id", ""), st, row.get("source_path", ""), row.get("error", "")[:300]])
            ctx.hit("INT-003", f"{row.get('artifact_id')}: {row.get('source_path')} - {row.get('error', '')[:200]}",
                    source="manifest.csv")
        if st != "collected" or not row.get("dest_path") or not row.get("sha256"):
            continue
        rel = row["dest_path"].replace("\\", "/")
        p = case.root.joinpath(*[x for x in rel.split("/") if x])
        if not p.is_file():
            missing += 1
            ctx.hit("INT-002", row["dest_path"], source="manifest.csv")
            continue
        if sha256_file(p) != row["sha256"].upper():
            mismatched += 1
            ctx.hit("INT-001", f"{row['dest_path']} (manifest {row['sha256'][:16]}...)", source="manifest.csv")
        else:
            verified += 1

    zip_text = {"ok": "matches .sha256", "mismatch": "DOES NOT MATCH .sha256", "absent": "no .sha256 file next to ZIP",
                "n/a": "input was a folder"}[zc.status]
    rows = [
        ["ZIP hash", zip_text],
        ["Files verified (SHA256 = manifest)", verified],
        ["Hash mismatches", mismatched],
        ["Missing files", missing],
    ] + [[f"Manifest status '{k}'", v] for k, v in sorted(status_counts.items())]
    ctx.section("integrity", "Evidence integrity", ["Check", "Result"], rows,
                "Every collected file is re-hashed and compared with manifest.csv written at collection time.")
    ctx.section("collection_failures", "Collection failures", ["Artifact", "Status", "Source", "Error"], failures,
                "Artifacts WinTriage could not collect - analysis of these areas is incomplete.")
    ctx.result.meta["integrity"] = {"verified": verified, "mismatched": mismatched, "missing": missing, "zip": zc.status}
    return f"{verified} verified, {mismatched} mismatched, {missing} missing"
