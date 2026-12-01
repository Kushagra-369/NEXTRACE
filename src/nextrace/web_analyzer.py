import hashlib
import ipaddress
import json
import socket
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests

SECURITY_HEADERS = {
    "content-security-policy": "Content Security Policy",
    "strict-transport-security": "HTTP Strict Transport Security",
    "x-content-type-options": "MIME Sniffing Protection",
    "x-frame-options": "Clickjacking Protection",
    "referrer-policy": "Referrer Policy",
    "permissions-policy": "Browser Permissions Policy",
}

MAX_REDIRECTS = 5


def validate_url(url, allow_private=False):
    try:
        parsed = urlparse(url)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            return False

        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            return False

        if allow_private:
            return True

        try:
            literal_ip = ipaddress.ip_address(parsed.hostname)
            return literal_ip.is_global
        except ValueError:
            pass

        try:
            addresses = {
                item[4][0]
                for item in socket.getaddrinfo(
                    parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80),
                    type=socket.SOCK_STREAM
                )
            }
            return bool(addresses) and all(
                ipaddress.ip_address(address).is_global
                for address in addresses
            )
        except (OSError, ValueError):
            return False

    except (ValueError, TypeError):
        return False


def sanitize_report_url(url):
    """Redact sensitive query parameters before storing or displaying URLs."""
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    sensitive = {"payload", "token", "access_token", "code", "state", "session"}
    parts = urlsplit(url)
    query = [
        (key, "[REDACTED]" if key.lower() in sensitive else value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
    ]
    return urlunsplit((
        parts.scheme, parts.netloc, parts.path, urlencode(query), ""
    ))


def analyze_web(target, allow_private=False):
    if not validate_url(target, allow_private=allow_private):
        raise ValueError(
            "Target URL is invalid or resolves to a non-public IP. "
            "Private targets require explicit authorization."
        )

    current_url = target
    visited_states = set()
    redirect_chain = []
    response = None
    analysis_status = "completed"
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    })

    def cookie_fingerprint():
        return tuple(sorted(
            (
                cookie.domain,
                cookie.path,
                cookie.name,
                hashlib.sha256((cookie.value or "").encode()).hexdigest(),
            )
            for cookie in session.cookies
        ))

    visited_states.add((current_url, cookie_fingerprint()))

    try:
        for redirect_count in range(MAX_REDIRECTS + 1):
            response = session.get(
                current_url,
                timeout=10,
                allow_redirects=False,
            )

            if not (response.is_redirect or response.is_permanent_redirect):
                break

            location = response.headers.get("Location")
            redirect_chain.append({
                "url": sanitize_report_url(current_url),
                "status_code": response.status_code,
                "location": sanitize_report_url(urljoin(current_url, location)) if location else None,
            })

            if not location:
                break

            next_url = urljoin(current_url, location)

            if not validate_url(next_url, allow_private=allow_private):
                raise ValueError(
                    "Redirect blocked: destination is invalid or non-public."
                )

            next_state = (next_url, cookie_fingerprint())

            if next_state in visited_states:
                analysis_status = "redirect_loop"
                break

            if redirect_count >= MAX_REDIRECTS:
                analysis_status = "redirect_limit_exceeded"
                break

            visited_states.add(next_state)
            current_url = next_url

    except requests.RequestException as error:
        raise RuntimeError(f"Connection failed: {error}") from error

    headers = {
        key.lower(): value
        for key, value in response.headers.items()
    }

    raw_final_url = getattr(response, "url", None) or current_url
    final_url = sanitize_report_url(raw_final_url)
    parsed_final = urlparse(final_url)

    auth_indicators = ("/login", "/signin", "/sign-in", "/auth")
    redirect_urls = [
        item.get("url", "") + " " + (item.get("location") or "")
        for item in redirect_chain
    ]

    auth_redirect_detected = any(
        indicator in url.lower()
        for url in redirect_urls
        for indicator in auth_indicators
    )

    if (
        response.status_code in (401, 403)
        or any(word in parsed_final.path.lower()
               for word in ("login", "signin", "sign-in", "auth"))
        or (
            analysis_status == "redirect_loop"
            and auth_redirect_detected
        )
    ):
        analysis_status = "authentication_required"

    findings = []

    for header, description in SECURITY_HEADERS.items():
        if header == "strict-transport-security" and parsed_final.scheme != "https":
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
        "final_url": final_url,
        "status_code": response.status_code,
        "analysis_status": analysis_status,
        "assessment_scope": (
            "authentication_flow"
            if analysis_status == "authentication_required"
            else "application_response"
        ),
        "assessment_complete": analysis_status == "completed",
        "assessment_note": (
            "Authentication redirect or login cycle detected. Header findings describe the last HTTP response, "
            "not the protected application. Application assessment is inconclusive."
            if analysis_status == "authentication_required"
            else "Assessment describes the HTTP response received by the scanner."
        ),
        "redirect_count": len(redirect_chain),
        "redirect_chain": redirect_chain,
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
