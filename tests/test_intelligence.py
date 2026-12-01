import json

from nextrace.intelligence import generate_intelligence_report


def write_report(base, folder, filename, data):
    directory = base / "reports" / folder
    directory.mkdir(parents=True, exist_ok=True)
    (directory / filename).write_text(json.dumps(data), encoding="utf-8")


def test_collects_linux_findings_and_calculates_score(tmp_path):
    write_report(tmp_path, "linux_scans", "linux.json", {
        "timestamp": "2026-01-01T00:00:00Z",
        "findings": [
            {"severity": "high", "title": "Risky SUID", "evidence": "/tmp/a",
             "recommendation": "Review", "check": "suid"}
        ]
    })
    report = generate_intelligence_report(tmp_path)
    assert report["finding_count"] == 1
    assert report["risk_score"] == 75
    assert report["severity_counts"]["high"] == 1


def test_ignores_localhost_host_listener(tmp_path):
    write_report(tmp_path, "host_scans", "host.json", {
        "listeners": [
            {"port": 8000, "protocol": "tcp", "local_address": "127.0.0.1:8000",
             "exposure": "localhost_only", "severity": "medium"}
        ]
    })
    report = generate_intelligence_report(tmp_path)
    assert report["finding_count"] == 0


def test_includes_non_local_host_listener(tmp_path):
    write_report(tmp_path, "host_scans", "host.json", {
        "listeners": [
            {"port": 8080, "protocol": "tcp", "local_address": "0.0.0.0:8080",
             "exposure": "all_interfaces", "severity": "high", "process": "server"}
        ]
    })
    report = generate_intelligence_report(tmp_path)
    assert report["finding_count"] == 1
    assert report["findings"][0]["source"] == "HOST"
    assert report["risk_score"] == 75


def test_web_missing_headers_are_included(tmp_path):
    write_report(tmp_path, "web_scans", "web.json", {
        "target": "https://example.test",
        "headers": [
            {"header": "content-security-policy", "description": "Content Security Policy",
             "status": "missing"}
        ]
    })
    report = generate_intelligence_report(tmp_path)
    assert report["finding_count"] == 1
    assert report["findings"][0]["source"] == "WEB"


def test_tls_expiry_is_detected(tmp_path):
    write_report(tmp_path, "tls_scans", "tls.json", {
        "target": "https://example.test",
        "certificate_valid": True,
        "days_remaining": 5,
        "tls_version": "TLSv1.3"
    })
    report = generate_intelligence_report(tmp_path)
    assert report["finding_count"] == 1
    assert report["findings"][0]["severity"] == "high"


def test_missing_reports_are_not_called_clean(tmp_path):
    report = generate_intelligence_report(tmp_path)
    assert report["source_count"] == 0
    assert report["finding_count"] == 0
    assert all(not source["available"] for source in report["sources"].values())


def test_duplicate_observations_are_merged(tmp_path):
    item = {
        "severity": "medium", "title": "Same issue",
        "evidence": "same evidence", "recommendation": "review", "check": "config"
    }
    write_report(tmp_path, "linux_scans", "linux.json", {"findings": [item]})
    write_report(tmp_path, "process_scans", "process.json", {"findings": [item]})
    report = generate_intelligence_report(tmp_path)
    assert report["observation_count"] == 2
    assert report["finding_count"] == 1
    assert report["duplicate_count"] == 1
    assert len(report["findings"][0]["sources"]) == 2


def test_risk_score_caps_at_100(tmp_path):
    findings = [
        {"severity": "critical", "title": f"Critical {i}", "evidence": str(i),
         "recommendation": "review", "check": "test"}
        for i in range(8)
    ]
    write_report(tmp_path, "linux_scans", "linux.json", {"findings": findings})
    report = generate_intelligence_report(tmp_path)
    assert report["risk_score"] == 100
    assert report["risk_level"] == "critical"


def test_symlinked_suid_paths_are_deduplicated(tmp_path):
    from nextrace.intelligence import _observation, _fingerprint

    real_dir = tmp_path / "usr" / "bin"
    alias_dir = tmp_path / "bin"
    real_dir.mkdir(parents=True)
    alias_dir.mkdir()

    real_file = real_dir / "sample-tool"
    real_file.write_text("test")
    (alias_dir / "sample-tool").symlink_to(real_file)

    first = _observation(
        "LINUX", "medium", f"SUID binary: {real_file}",
        "Owner UID: 0; permissions: 0o4755", "Review", "suid"
    )
    second = _observation(
        "LINUX", "medium", f"SUID binary: {alias_dir / 'sample-tool'}",
        "Owner UID: 0; permissions: 0o4755", "Review", "suid"
    )

    assert _fingerprint(first) == _fingerprint(second)


def test_many_medium_findings_do_not_automatically_become_critical(tmp_path):
    findings = [
        {"severity": "medium", "title": f"Medium {i}",
         "evidence": str(i), "recommendation": "Review", "check": "test"}
        for i in range(41)
    ]
    write_report(tmp_path, "linux_scans", "linux.json", {"findings": findings})

    report = generate_intelligence_report(tmp_path)

    assert report["risk_score"] == 60
    assert report["risk_level"] == "medium"
