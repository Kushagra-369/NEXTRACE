from nextrace.linux_auditor import (
    analyze_ssh_config,
    calculate_risk_score,
)


def test_prohibit_password_is_not_full_root_login():
    findings = analyze_ssh_config({
        "permitrootlogin": "prohibit-password",
        "passwordauthentication": "no",
        "pubkeyauthentication": "yes",
        "maxauthtries": "4",
    })
    assert not any(
        item["title"] == "Root SSH login is fully permitted"
        for item in findings
    )


def test_root_login_yes_is_medium():
    findings = analyze_ssh_config({"permitrootlogin": "yes"})
    assert any(
        item["severity"] == "medium"
        and item["title"] == "Root SSH login is fully permitted"
        for item in findings
    )


def test_ssh_password_authentication_is_detected():
    findings = analyze_ssh_config({"passwordauthentication": "yes"})
    assert any(item["check"] == "ssh" and item["severity"] == "medium"
               for item in findings)


def test_max_auth_tries_is_low_severity():
    findings = analyze_ssh_config({"maxauthtries": "6"})
    assert len(findings) == 1
    assert findings[0]["severity"] == "low"


def test_risk_score_weights_and_cap():
    findings = [
        {"check": "ssh", "title": "A", "evidence": "x", "severity": "medium"},
        {"check": "ssh", "title": "B", "evidence": "y", "severity": "low"},
        {"check": "ssh", "title": "C", "evidence": "z", "severity": "info"},
    ]
    assert calculate_risk_score(findings) == 13
    many = [
        {"check": "test", "title": f"Finding {i}",
         "evidence": str(i), "severity": "medium"}
        for i in range(10)
    ]
    assert calculate_risk_score(many) == 100


def test_duplicate_findings_do_not_inflate_score():
    finding = {
        "check": "ssh", "title": "Password auth",
        "evidence": "yes", "severity": "medium"
    }
    assert calculate_risk_score([finding, finding]) == 10
