from nextrace.process_auditor import (
    _inspect_process,
    calculate_risk_score,
)


def test_risk_score_weights():
    findings = [
        {"check": "a", "title": "one", "evidence": "x", "severity": "high"},
        {"check": "b", "title": "two", "evidence": "y", "severity": "medium"},
        {"check": "c", "title": "three", "evidence": "z", "severity": "low"},
    ]
    assert calculate_risk_score(findings) == 38


def test_risk_score_caps_at_100():
    findings = [
        {"check": str(i), "title": "risk", "evidence": str(i), "severity": "critical"}
        for i in range(4)
    ]
    assert calculate_risk_score(findings) == 100


def test_duplicate_findings_do_not_inflate_score():
    finding = {
        "check": "permissions",
        "title": "Writable file",
        "evidence": "/tmp/test",
        "severity": "high",
    }
    assert calculate_risk_score([finding, finding]) == 25


def test_info_findings_have_zero_weight():
    finding = {
        "check": "inventory",
        "title": "Informational",
        "evidence": "test",
        "severity": "info",
    }
    assert calculate_risk_score([finding]) == 0


def test_process_inspection_does_not_expose_cmdline():
    import os

    process = _inspect_process(os.getpid())
    assert process is not None
    assert "pid" in process
    assert "ppid" in process
    assert "user" in process
    assert "executable" in process
    assert "cmdline" not in process
    assert "command_line" not in process
