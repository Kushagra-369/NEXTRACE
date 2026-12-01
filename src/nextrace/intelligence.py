"""Aggregate saved NEXTRACE reports into a unified security overview."""
import json
import re
import math
from datetime import datetime, timezone
from pathlib import Path

REPORT_FOLDERS = {
    "LINUX": "linux_scans",
    "HOST": "host_scans",
    "PROCESS": "process_scans",
    "WEB": "web_scans",
    "TLS": "tls_scans",
}

SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}

def _latest_report(base: Path, folder: str):
    directory = base / "reports" / folder
    files = sorted(
        directory.glob("*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for path in files:
        try:
            return json.loads(path.read_text(encoding="utf-8")), path.name
        except (OSError, json.JSONDecodeError):
            continue
    return None, None


def _observation(source, severity, title, evidence="", recommendation="",
                 category="configuration"):
    severity = str(severity or "info").lower()
    if severity not in SEVERITY_WEIGHTS:
        severity = "info"
    return {
        "source": source,
        "severity": severity,
        "title": str(title)[:300],
        "evidence": str(evidence)[:1000],
        "recommendation": str(recommendation)[:1000],
        "category": category,
    }


def _fingerprint(item):
    # Resolve filesystem aliases such as /bin and /usr/bin before deduplication.
    title = item["title"].strip().lower()
    match = re.match(r"^(suid binary:\s*)(.+)$", title)

    if match:
        try:
            canonical_path = str(Path(match.group(2)).resolve(strict=False))
            title = match.group(1) + canonical_path
        except (OSError, RuntimeError):
            pass

    text = "|".join((
        item["category"],
        title,
        item["evidence"].strip().lower(),
    ))
    return re.sub(r"\s+", " ", text)


def _collect(report_type, data):
    observations = []

    if report_type in ("LINUX", "PROCESS"):
        for finding in data.get("findings", []):
            observations.append(_observation(
                report_type,
                finding.get("severity"),
                finding.get("title") or finding.get("check") or "Security finding",
                finding.get("evidence", ""),
                finding.get("recommendation", ""),
                finding.get("check", "configuration"),
            ))

    elif report_type == "HOST":
        for listener in data.get("listeners", []):
            exposure = listener.get("exposure", "unknown")
            if exposure == "localhost_only":
                continue
            if exposure == "all_interfaces":
                severity = listener.get("severity") or "medium"
            elif exposure == "specific_interface":
                severity = listener.get("severity") or "low"
            else:
                severity = "info"

            observations.append(_observation(
                "HOST",
                severity,
                f"Listening service on port {listener.get('port') or 'unknown'}",
                (
                    f"{listener.get('protocol', 'unknown')} "
                    f"{listener.get('local_address', 'unknown')}; "
                    f"exposure={exposure}; process={listener.get('process', 'unknown')}"
                ),
                "Verify whether this service should listen on this interface. "
                "Review firewall and routing rules; binding alone does not prove reachability.",
                "network-exposure",
            ))

    elif report_type == "WEB":
        for header in data.get("headers", []):
            if header.get("status") == "missing":
                name = header.get("description") or header.get("header") or "Security header"
                observations.append(_observation(
                    "WEB", "medium",
                    f"Missing HTTP security header: {name}",
                    f"Header: {header.get('header', 'unknown')}; target: {data.get('target', 'unknown')}",
                    "Review whether this header is applicable and configure an appropriate policy.",
                    "http-header",
                ))

    elif report_type == "TLS":
        if data.get("certificate_valid") is False:
            observations.append(_observation(
                "TLS", "high", "TLS certificate is invalid",
                f"Target: {data.get('target', 'unknown')}",
                "Inspect the certificate chain, hostname and validity dates.",
                "tls-certificate",
            ))

        days = data.get("days_remaining")
        if isinstance(days, (int, float)):
            if days < 0:
                severity = "high"
                title = "TLS certificate has expired"
            elif days <= 7:
                severity = "high"
                title = "TLS certificate expires within 7 days"
            elif days <= 30:
                severity = "medium"
                title = "TLS certificate expires within 30 days"
            else:
                severity = None
                title = None

            if severity:
                observations.append(_observation(
                    "TLS", severity, title,
                    f"Target: {data.get('target', 'unknown')}; days remaining: {days}",
                    "Renew the certificate before expiry and verify automated renewal.",
                    "tls-expiry",
                ))

        version = str(data.get("tls_version") or "").upper()
        if version and version not in ("TLSV1.2", "TLSV1.3"):
            observations.append(_observation(
                "TLS", "high", f"Legacy TLS protocol reported: {version}",
                f"Target: {data.get('target', 'unknown')}",
                "Review server protocol configuration and prefer TLS 1.2 or TLS 1.3.",
                "tls-protocol",
            ))

    return observations


def generate_intelligence_report(base_dir="."):
    base = Path(base_dir)
    sources = {}
    observations = []

    for report_type, folder in REPORT_FOLDERS.items():
        data, filename = _latest_report(base, folder)
        if data is None:
            sources[report_type] = {"available": False, "filename": None}
            continue

        sources[report_type] = {
            "available": True,
            "filename": filename,
            "timestamp": data.get("timestamp"),
        }
        observations.extend(_collect(report_type, data))

    merged = {}
    for item in observations:
        key = _fingerprint(item)
        if key not in merged:
            merged[key] = {**item, "sources": [item["source"]]}
        else:
            if item["source"] not in merged[key]["sources"]:
                merged[key]["sources"].append(item["source"])
            # Keep the highest severity when duplicate observations are merged.
            old = merged[key]["severity"]
            if SEVERITY_WEIGHTS[item["severity"]] > SEVERITY_WEIGHTS[old]:
                merged[key]["severity"] = item["severity"]

    findings = list(merged.values())
    findings.sort(
        key=lambda item: SEVERITY_WEIGHTS[item["severity"]],
        reverse=True,
    )

    counts = {severity: 0 for severity in SEVERITY_WEIGHTS}
    for item in findings:
        counts[item["severity"]] += 1

    severity_bases = {
        "critical": 90,
        "high": 70,
        "medium": 40,
        "low": 15,
        "info": 0,
    }

    highest_base = max(
        (severity_bases[item["severity"]] for item in findings),
        default=0,
    )
    scored_count = sum(
        1 for item in findings if item["severity"] != "info"
    )
    count_bonus = min(20, round(5 * math.log2(1 + scored_count)))
    risk_score = min(100, highest_base + count_bonus)

    risk_level = (
        "critical" if risk_score >= 85 else
        "high" if risk_score >= 65 else
        "medium" if risk_score >= 35 else
        "low" if risk_score > 0 else "no scored findings"
    )

    return {
        "tool": "NEXTRACE",
        "report_type": "SECURITY_INTELLIGENCE",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sources": sources,
        "source_count": sum(1 for source in sources.values() if source["available"]),
        "observation_count": len(observations),
        "finding_count": len(findings),
        "duplicate_count": len(observations) - len(findings),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "scored_finding_count": scored_count,
        "score_model": (
            "Highest severity base score plus logarithmic finding-count "
            "bonus capped at 20. Informational findings do not increase score."
        ),
        "severity_counts": counts,
        "findings": findings,
        "disclaimer": (
            "This report correlates the latest saved scanner reports. "
            "It is a prioritization aid, not proof of exploitability or "
            "internet reachability. Missing source reports are not treated "
            "as clean results. Review findings manually."
        ),
    }
