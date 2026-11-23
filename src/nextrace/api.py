import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from nextrace.web_analyzer import analyze_web, export_json
from nextrace.tls_analyzer import analyze_tls

app = FastAPI(title="NEXTRACE API", version="1.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

REPORT_DIR = Path("reports/web_scans")
TLS_REPORT_DIR = Path("reports/tls_scans")
REPORT_DIR.mkdir(parents=True, exist_ok=True)
TLS_REPORT_DIR.mkdir(parents=True, exist_ok=True)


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
def get_reports():
    reports = []

    for directory in (REPORT_DIR, TLS_REPORT_DIR):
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
                    "target": data.get("target"),
                    "status_code": data.get("status_code"),
                    "timestamp": data.get("timestamp"),
                    "headers_checked": len(data.get("headers", [])),
                    "type": "TLS" if directory == TLS_REPORT_DIR else "WEB",
                })
            except (OSError, json.JSONDecodeError):
                continue

    reports.sort(key=lambda r: r.get("timestamp") or "", reverse=True)
    return {"count": len(reports), "reports": reports[:50]}


@app.post("/api/web/analyze")
def web_analysis(request: AnalysisRequest):
    if not request.authorized:
        raise HTTPException(status_code=403, detail="Authorization required.")

    try:
        result = analyze_web(request.target)
        return save_report(result, REPORT_DIR, "web")
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except RuntimeError as error:
        raise HTTPException(status_code=502, detail=str(error))


@app.post("/api/tls/analyze")
def tls_analysis(request: AnalysisRequest):
    if not request.authorized:
        raise HTTPException(status_code=403, detail="Authorization required.")

    try:
        result = analyze_tls(request.target)
        return save_report(result, TLS_REPORT_DIR, "tls")
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
    except RuntimeError as error:
        raise HTTPException(status_code=502, detail=str(error))
