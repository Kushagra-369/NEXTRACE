import json
import os
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from nextrace.web_analyzer import analyze_web, export_json
from nextrace.tls_analyzer import analyze_tls
from nextrace.host_auditor import audit_host_network
from nextrace.linux_auditor import audit_linux
from nextrace.process_auditor import audit_process_and_services
from nextrace.intelligence import generate_intelligence_report
from nextrace.security import require_admin

app = FastAPI(title="NEXTRACE API", version="1.1.0")

cors_origins = [
    origin.strip()
    for origin in os.getenv(
        "NEXTRACE_CORS_ORIGINS",
        "http://127.0.0.1:5173,http://localhost:5173",
    ).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

REPORT_DIR = Path("reports/web_scans")
TLS_REPORT_DIR = Path("reports/tls_scans")
LINUX_REPORT_DIR = Path("reports/linux_scans")
HOST_REPORT_DIR = Path("reports/host_scans")
PROCESS_REPORT_DIR = Path("reports/process_scans")
INTELLIGENCE_REPORT_DIR = Path("reports/intelligence")
REPORT_DIR.mkdir(parents=True, exist_ok=True)
TLS_REPORT_DIR.mkdir(parents=True, exist_ok=True)
LINUX_REPORT_DIR.mkdir(parents=True, exist_ok=True)
HOST_REPORT_DIR.mkdir(parents=True, exist_ok=True)
PROCESS_REPORT_DIR.mkdir(parents=True, exist_ok=True)
INTELLIGENCE_REPORT_DIR.mkdir(parents=True, exist_ok=True)


class LocalAuditRequest(BaseModel):
    authorized: bool


class AnalysisRequest(BaseModel):
    target: str = Field(min_length=8, max_length=2048)
    authorized: bool


def save_report(result, directory, prefix):
    now = datetime.now(timezone.utc)
    result["timestamp"] = now.isoformat()
    filename = now.strftime(f"{prefix}_%Y%m%d_%H%M%S_%f.json")
    path = export_json(result, directory / filename)
    result["report_path"] = str(path)
    return result


@app.get("/health")
def health():
    return {"tool": "NEXTRACE", "version": "1.1.0", "status": "online"}


@app.get("/api/reports")
def get_reports(admin: str = Depends(require_admin)):
    reports = []

    report_sources = (
        (REPORT_DIR, "WEB"),
        (TLS_REPORT_DIR, "TLS"),
        (LINUX_REPORT_DIR, "LINUX"),
        (HOST_REPORT_DIR, "HOST"),
        (PROCESS_REPORT_DIR, "PROCESS"),
        (INTELLIGENCE_REPORT_DIR, "INTELLIGENCE"),
    )

    for directory, report_type in report_sources:
        for path in sorted(
            directory.glob("*.json"),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        ):
            try:
                with path.open(encoding="utf-8") as file:
                    data = json.load(file)

                reports.append({
                    "filename": path.name,
                    "target": data.get("target") or data.get("hostname") or "Local system",
                    "status_code": data.get("status_code"),
                    "timestamp": data.get("timestamp"),
                    "headers_checked": len(data.get("headers", [])),
                    "finding_count": data.get("finding_count", len(data.get("findings", []))),
                    "risk_score": data.get("risk_score"),
                    "risk_level": data.get("risk_level"),
                    "summary": data.get("summary"),
                    "type": report_type,
                })
            except (OSError, json.JSONDecodeError):
                continue

    reports.sort(key=lambda r: r.get("timestamp") or "", reverse=True)
    return {"count": len(reports), "reports": reports[:50]}


@app.post("/api/web/analyze")
def web_analysis(request: AnalysisRequest):
    if not request.authorized:
        raise HTTPException(status_code=403, detail="Confirm authorization before scanning.")

    try:
        result = analyze_web(request.target)
        return result
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except RuntimeError as error:
        raise HTTPException(status_code=502, detail=str(error))


@app.post("/api/tls/analyze")
def tls_analysis(request: AnalysisRequest):
    if not request.authorized:
        raise HTTPException(status_code=403, detail="Confirm authorization before scanning.")

    try:
        result = analyze_tls(request.target)
        return result
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except RuntimeError as error:
        raise HTTPException(status_code=502, detail=str(error))



@app.post("/api/linux/audit")
def linux_audit(request: LocalAuditRequest, admin: str = Depends(require_admin)):
    try:
        result = audit_linux()
        return save_report(result, LINUX_REPORT_DIR, "linux")
    except RuntimeError as error:
        raise HTTPException(status_code=500, detail=str(error))


@app.post("/api/host/audit")
def host_network_audit(request: LocalAuditRequest, admin: str = Depends(require_admin)):
    try:
        result = audit_host_network()
        return save_report(result, HOST_REPORT_DIR, "host")
    except RuntimeError as error:
        raise HTTPException(status_code=500, detail=str(error))



@app.post("/api/process/audit")
def process_service_audit(request: LocalAuditRequest, admin: str = Depends(require_admin)):
    try:
        result = audit_process_and_services()
        return save_report(result, PROCESS_REPORT_DIR, "process")
    except RuntimeError as error:
        raise HTTPException(status_code=500, detail=str(error))


@app.post("/api/intelligence/analyze")
def security_intelligence(request: LocalAuditRequest, admin: str = Depends(require_admin)):
    try:
        result = generate_intelligence_report()
        return save_report(result, INTELLIGENCE_REPORT_DIR, "intelligence")
    except RuntimeError as error:
        raise HTTPException(status_code=500, detail=str(error))
