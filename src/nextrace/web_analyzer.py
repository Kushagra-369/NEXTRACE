import json
from pathlib import Path
from urllib.parse import urlparse

import requests


SECURITY_HEADERS = {
    "content-security-policy": "Content Security Policy",
    "strict-transport-security": "HTTP Strict Transport Security",
    "x-content-type-options": "MIME Sniffing Protection",
    "x-frame-options": "Clickjacking Protection",
    "referrer-policy": "Referrer Policy",
    "permissions-policy": "Browser Permissions Policy",
}


def validate_url(url):
    try:
        parsed = urlparse(url)
        return (
            parsed.scheme in ("http", "https")
            and bool(parsed.hostname)
            and not parsed.username
            and not parsed.password
        )
    except ValueError:
        return False


def analyze_web(target):
    if not validate_url(target):
        raise ValueError("Invalid HTTP/HTTPS URL.")

    try:
        response = requests.get(
            target,
            timeout=10,
            allow_redirects=True,
            headers={"User-Agent": "NEXTRACE/1.1"},
        )
    except requests.RequestException as error:
        raise RuntimeError(f"Connection failed: {error}") from error

    headers = {
        key.lower(): value
        for key, value in response.headers.items()
    }

    findings = []

    for header, description in SECURITY_HEADERS.items():
        if header == "strict-transport-security" and urlparse(response.url).scheme != "https":
            status = "not_applicable"
        else:
            status = "present" if header in headers else "missing"

        findings.append({
            "header": header,
            "description": description,
            "status": status,
        })

    return {
        "tool": "NEXTRACE",
        "version": "1.1.0",
        "target": target,
        "final_url": response.url,
        "status_code": response.status_code,
        "server": response.headers.get("Server", "Not disclosed"),
        "content_type": response.headers.get("Content-Type", "Unknown"),
        "headers": findings,
    }


def export_json(result, output_path):
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(result, file, indent=4)

    return path
