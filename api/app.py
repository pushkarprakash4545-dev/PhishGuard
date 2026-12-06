"""FastAPI web server exposing PhishGuard analysis and report endpoints."""

import json
import os
import re
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from src.email_analyzer import analyze_email_content
from src.report_generator import save_reports
from src.threat_intel import check_url, validate_url

from .schemas import (
    EmailScanRequest,
    EmailScanResponse,
    ReportSummary,
    SampleEmail,
    SavedFilesResponse,
    UrlScanRequest,
    UrlScanResponse,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REPORTS_DIR = PROJECT_ROOT / "reports"
SAMPLES_DIR = PROJECT_ROOT / "samples"
FRONTEND_DIST_DIR = PROJECT_ROOT / "frontend" / "dist"

MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB
SAFE_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9._-]+$")

SAMPLE_LABELS = {
    "legitimate_email.txt": "Legitimate Email",
    "suspicious_email.txt": "Suspicious Email",
    "lab_phishing_email.txt": "Lab Phishing Email",
}


def _get_cors_origins() -> list[str]:
    env_origins = os.getenv("PHISHGUARD_CORS_ORIGINS", "")
    if env_origins.strip():
        return [origin.strip() for origin in env_origins.split(",") if origin.strip()]
    return [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
        "http://127.0.0.1:4173",
    ]


def _sanitize_source_filename(filename: str | None, default: str = "uploaded_email.txt") -> str:
    if not filename:
        return default
    name = Path(filename).name.strip()
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", name)
    return cleaned or default


def _resolve_report_path(report_id: str, ext: Literal["json", "txt"]) -> Path:
    """Safely resolve a report file path within REPORTS_DIR, preventing path traversal."""
    cleaned = report_id.strip()
    if cleaned.endswith(".json") or cleaned.endswith(".txt"):
        cleaned = Path(cleaned).stem

    if not cleaned or ".." in cleaned or not SAFE_NAME_PATTERN.fullmatch(cleaned):
        raise HTTPException(status_code=400, detail="Invalid report identifier.")

    reports_root = REPORTS_DIR.resolve()
    target = (reports_root / f"{cleaned}.{ext}").resolve()

    if target.parent != reports_root:
        raise HTTPException(status_code=400, detail="Invalid report path.")

    return target


app = FastAPI(
    title="PhishGuard Security API",
    description="REST API for PhishGuard email security forensics, URL threat intelligence, and report management.",
    version="3.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health_check():
    reports_count = len(list(REPORTS_DIR.glob("email_report_*.json"))) if REPORTS_DIR.exists() else 0
    return {
        "status": "ok",
        "service": "PhishGuard Security API",
        "version": "3.2.0",
        "reports_count": reports_count,
    }


@app.get("/api/samples", response_model=list[SampleEmail])
def list_samples():
    if not SAMPLES_DIR.exists():
        return []

    samples: list[SampleEmail] = []
    for path in sorted(SAMPLES_DIR.glob("*.txt")):
        content = path.read_text(encoding="utf-8-sig")
        samples.append(
            SampleEmail(
                id=path.stem,
                filename=path.name,
                label=SAMPLE_LABELS.get(path.name, path.stem.replace("_", " ").title()),
                content=content,
            )
        )
    return samples


@app.post("/api/scan/email", response_model=EmailScanResponse)
def scan_email_endpoint(payload: EmailScanRequest):
    content = payload.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="Email content cannot be empty.")

    source_name = _sanitize_source_filename(payload.filename, default="pasted_email.txt")
    report_data = analyze_email_content(content, source_name=source_name, verbose=False)

    saved_files = None
    if payload.save_report:
        saved = save_reports(report_data, output_dir=REPORTS_DIR)
        saved_files = SavedFilesResponse(
            json=saved["json"].name,
            txt=saved["txt"].name,
        )
        saved_report = json.loads(saved["json"].read_text(encoding="utf-8"))
        report_data = saved_report

    return EmailScanResponse(report=report_data, saved_files=saved_files)


@app.post("/api/scan/email/upload", response_model=EmailScanResponse)
async def upload_and_scan_email(
    file: UploadFile = File(...),
    save_report: bool = Form(True),
):
    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds 2 MB limit.")

    if not raw_bytes.strip():
        raise HTTPException(status_code=400, detail="Uploaded email file is empty.")

    try:
        content = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        content = raw_bytes.decode("latin-1", errors="replace")

    source_name = _sanitize_source_filename(file.filename, default="uploaded_email.txt")
    report_data = analyze_email_content(content, source_name=source_name, verbose=False)

    saved_files = None
    if save_report:
        saved = save_reports(report_data, output_dir=REPORTS_DIR)
        saved_files = SavedFilesResponse(
            json=saved["json"].name,
            txt=saved["txt"].name,
        )
        report_data = json.loads(saved["json"].read_text(encoding="utf-8"))

    return EmailScanResponse(report=report_data, saved_files=saved_files)


@app.post("/api/scan/url", response_model=UrlScanResponse)
def scan_url_endpoint(payload: UrlScanRequest):
    url = payload.url.strip()
    if not validate_url(url):
        raise HTTPException(
            status_code=400,
            detail="Invalid URL. Provide a valid absolute HTTP or HTTPS URL without embedded credentials.",
        )

    result = check_url(url)
    return UrlScanResponse(url=url, valid=True, result=result)


@app.get("/api/reports", response_model=list[ReportSummary])
def list_reports():
    if not REPORTS_DIR.exists():
        return []

    summaries: list[tuple[str, ReportSummary]] = []
    for json_path in REPORTS_DIR.glob("email_report_*.json"):
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue

        email_info = data.get("email_information") or {}
        auth_info = data.get("authentication") or {}
        risk = data.get("risk_assessment") or {}
        txt_path = json_path.with_suffix(".txt")
        generated_at = data.get("generated_at")
        sort_key = str(generated_at or json_path.stat().st_mtime)

        summaries.append(
            (
                sort_key,
                ReportSummary(
                    id=json_path.stem,
                    json_filename=json_path.name,
                    txt_filename=txt_path.name if txt_path.exists() else None,
                    generated_at=generated_at,
                    analyzed_file=data.get("analyzed_file", json_path.stem),
                    sender=email_info.get("sender", "Not found"),
                    subject=email_info.get("subject", "Not found"),
                    score=int(risk.get("score", 0)),
                    classification=risk.get("classification", "UNKNOWN"),
                    url_count=len(data.get("extracted_urls") or []),
                    findings_count=len(data.get("security_findings") or []),
                    email_indicator_score=int(risk.get("email_indicator_score", 0)),
                    url_risk_contribution=int(risk.get("url_risk_contribution", 0)),
                    spf=str(auth_info.get("spf", "not found")),
                    dkim=str(auth_info.get("dkim", "not found")),
                    dmarc=str(auth_info.get("dmarc", "not found")),
                ),
            )
        )

    summaries.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in summaries]


@app.get("/api/reports/{report_id}")
def get_report(report_id: str):
    json_path = _resolve_report_path(report_id, "json")
    if not json_path.exists():
        raise HTTPException(status_code=404, detail="Report not found.")

    try:
        return json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=500, detail=f"Failed to read report: {exc}") from exc


@app.get("/api/reports/{report_id}/download")
def download_report(
    report_id: str,
    format: Literal["json", "txt"] = Query(default="json"),
):
    file_path = _resolve_report_path(report_id, format)
    if not file_path.exists():
        raise HTTPException(status_code=404, detail=f"{format.upper()} report not found.")

    media_type = "application/json" if format == "json" else "text/plain; charset=utf-8"
    return FileResponse(
        path=file_path,
        media_type=media_type,
        filename=file_path.name,
    )


@app.delete("/api/reports/{report_id}")
def delete_report(report_id: str):
    json_path = _resolve_report_path(report_id, "json")
    txt_path = _resolve_report_path(report_id, "txt")

    if not json_path.exists() and not txt_path.exists():
        raise HTTPException(status_code=404, detail="Report not found.")

    deleted: list[str] = []
    if json_path.exists():
        json_path.unlink()
        deleted.append(json_path.name)
    if txt_path.exists():
        txt_path.unlink()
        deleted.append(txt_path.name)

    return {"deleted": deleted}


if FRONTEND_DIST_DIR.exists():
    assets_dir = FRONTEND_DIST_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        candidate = (FRONTEND_DIST_DIR / full_path).resolve()
        if full_path and candidate.is_file() and FRONTEND_DIST_DIR.resolve() in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(FRONTEND_DIST_DIR / "index.html")
