"""End-to-end: the synthetic compromised case must trigger the expected rules; the clean baseline must not."""

import pytest

EXPECTED = [
    # processes / execution
    "PROC-001", "PROC-002", "PROC-003", "PROC-004", "PROC-005", "PROC-006", "PROC-008",
    "CMD-001", "CMD-002", "CMD-003", "CMD-008", "CMD-011", "CMD-012", "CMD-013", "CMD-014", "CMD-023",
    # network
    "NET-001", "NET-002", "NET-003", "NET-004", "NET-005", "NET-006",
    # services / drivers
    "SVC-001", "SVC-002", "SVC-003", "SVC-004", "SVC-005", "SVC-006", "DRV-001", "DRV-002", "DRV-003",
    # persistence
    "TASK-001", "TASK-002", "TASK-003", "WMI-001", "WMI-002", "RUN-001", "RUN-002", "RUN-004", "RUN-005", "RUN-008",
    # accounts / defense / software
    "ACC-001", "ACC-002", "ACC-003", "ACC-004", "DEF-001", "DEF-002", "DEF-003", "DEF-004", "DEF-005", "DEF-006", "DEF-007", "SW-001",
    # user activity
    "BRW-001", "BRW-002", "BRW-003", "RB-001",
    # events (EvtxECmd CSV)
    "EVT-001", "EVT-002", "EVT-003", "EVT-004", "EVT-005", "EVT-006", "EVT-007", "EVT-009", "EVT-010", "EVT-011", "EVT-012", "EVT-013",
    # execution artifacts
    "EZ-001", "EZ-002",
    # integrity
    "INT-003",
]


@pytest.mark.parametrize("rule_id", EXPECTED)
def test_compromised_case_triggers(bad_result, rule_id):
    ids = {f.rule_id for f in bad_result.findings}
    assert rule_id in ids


def test_verdict_escalates(bad_result):
    verdict, css = bad_result.verdict()
    assert css == "critical"
    assert "escalate" in verdict


def test_all_analyzers_ran_without_error(bad_result):
    errors = [s for s in bad_result.statuses if not s.ran]
    assert errors == []


def test_baseline_has_no_alerts(good_result):
    noisy = [(f.rule_id, f.evidence) for f in good_result.findings if f.rule_id != "INT-003"]
    assert noisy == []


def test_baseline_verdict(good_result):
    assert good_result.verdict()[1] == "info"


def test_benign_items_are_not_flagged(bad_result):
    evidence = " ".join(f.evidence for f in bad_result.findings).lower()
    for benign in ("onedrive.exe", "msmpeng.exe", "scm event log", "scheduleddefrag", "securityhealthsystray", "notepad.exe",
                   "dl.delivery.mp.microsoft.com", "report.pdf", "domain admins"):
        assert benign not in evidence, benign


def test_duplicates_are_merged(bad_result):
    keys = [(f.rule_id, f.evidence) for f in bad_result.findings]
    assert len(keys) == len(set(keys))


def test_timeline_sorted_and_populated(bad_result):
    times = [e.time for e in bad_result.timeline]
    assert len(times) > 20
    assert times == sorted(times, reverse=True)


def test_sections_present(bad_result):
    keys = {s.key for s in bad_result.sections}
    for k in ("integrity", "processes", "external_connections", "services", "tasks", "autoruns", "downloads", "recycle",
              "failed_logons", "remote_logons", "service_installs", "ps_flagged", "defender_exclusions", "execution_flagged"):
        assert k in keys, k


def test_encoded_powershell_is_decoded_in_evidence(bad_result):
    f = next(f for f in bad_result.findings if f.rule_id == "CMD-002" and "PID 4200" in f.evidence)
    assert "decoded:" in f.evidence and "DownloadString" in f.evidence
