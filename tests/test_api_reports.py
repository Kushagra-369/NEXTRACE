import json

import pytest
import base64
from fastapi.testclient import TestClient

from nextrace import api


@pytest.fixture(autouse=True)
def configure_test_admin(monkeypatch):
    monkeypatch.setenv("NEXTRACE_ADMIN_USERNAME", "test-admin")
    monkeypatch.setenv("NEXTRACE_ADMIN_PASSWORD", "test-password")


def admin_client():
    client = TestClient(api.app)
    token = base64.b64encode(b"test-admin:test-password").decode()
    client.headers["Authorization"] = f"Basic {token}"
    return client


def write_report(directory, filename, payload):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / filename).write_text(json.dumps(payload), encoding="utf-8")


def test_report_history_includes_all_six_report_types(tmp_path, monkeypatch):
    directories = {
        "REPORT_DIR": "web_scans",
        "TLS_REPORT_DIR": "tls_scans",
        "LINUX_REPORT_DIR": "linux_scans",
        "HOST_REPORT_DIR": "host_scans",
        "PROCESS_REPORT_DIR": "process_scans",
        "INTELLIGENCE_REPORT_DIR": "intelligence",
    }

    for attribute, folder in directories.items():
        directory = tmp_path / folder
        monkeypatch.setattr(api, attribute, directory)
        write_report(
            directory,
            f"{folder}.json",
            {
                "timestamp": "2026-11-28T10:00:00+00:00",
                "target": "example.local" if attribute == "REPORT_DIR" else None,
                "status_code": 200 if attribute == "REPORT_DIR" else None,
                "headers": [{"header": "CSP"}] if attribute == "REPORT_DIR" else [],
                "findings": [{"title": "Sample finding"}],
                "finding_count": 1,
                "risk_score": 40,
                "risk_level": "medium",
            },
        )

    client = admin_client()
    response = client.get("/api/reports")

    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 6
    assert {report["type"] for report in body["reports"]} == {
        "WEB", "TLS", "LINUX", "HOST", "PROCESS", "INTELLIGENCE"
    }


def test_report_history_exposes_intelligence_metadata(tmp_path, monkeypatch):
    directory = tmp_path / "intelligence"

    # Isolate this test from historical reports in the real project folders.
    for report_dir in (
        "REPORT_DIR",
        "TLS_REPORT_DIR",
        "LINUX_REPORT_DIR",
        "HOST_REPORT_DIR",
        "PROCESS_REPORT_DIR",
    ):
        monkeypatch.setattr(api, report_dir, tmp_path / report_dir.lower())

    monkeypatch.setattr(api, "INTELLIGENCE_REPORT_DIR", directory)

    write_report(
        directory,
        "intelligence-test.json",
        {
            "timestamp": "2026-11-28T10:00:00+00:00",
            "risk_score": 60,
            "risk_level": "medium",
            "finding_count": 40,
            "findings": [{"title": "Finding"}],
        },
    )

    response = admin_client().get("/api/reports")

    assert response.status_code == 200
    report = next(
        item for item in response.json()["reports"]
        if item["filename"] == "intelligence-test.json"
    )
    assert report["type"] == "INTELLIGENCE"
    assert report["risk_score"] == 60
    assert report["risk_level"] == "medium"
    assert report["finding_count"] == 40


def test_report_history_skips_invalid_json(tmp_path, monkeypatch):
    report_directories = (
        "REPORT_DIR",
        "TLS_REPORT_DIR",
        "LINUX_REPORT_DIR",
        "HOST_REPORT_DIR",
        "PROCESS_REPORT_DIR",
        "INTELLIGENCE_REPORT_DIR",
    )

    for name in report_directories:
        directory = tmp_path / name
        directory.mkdir()
        monkeypatch.setattr(api, name, directory)

    web_directory = tmp_path / "REPORT_DIR"
    (web_directory / "broken.json").write_text("{invalid", encoding="utf-8")

    response = admin_client().get("/api/reports")

    assert response.status_code == 200
    assert response.json() == {"count": 0, "reports": []}
