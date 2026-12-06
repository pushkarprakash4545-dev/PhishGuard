"""FastAPI web server exposing PhishGuard analysis, SQLite persistence, JWT RBAC, and audit logs."""

import json
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import or_
from sqlalchemy.orm import Session

from src.email_analyzer import analyze_email_content
from src.report_generator import save_reports
from src.threat_intel import check_url, validate_url

from .database import configure_database, get_db, get_session, is_configured
from .models import AuditLog, ExtractedIOC, ScanReport, User
from .schemas import (
    AuditLogResponse,
    EmailScanRequest,
    EmailScanResponse,
    IOCRecordResponse,
    ReportSummary,
    SampleEmail,
    SavedFilesResponse,
    TokenResponse,
    UrlScanRequest,
    UrlScanResponse,
    UserLoginRequest,
    UserProfile,
    UserRegisterRequest,
)
from .security import (
    auth_rate_limiter,
    create_access_token,
    get_current_user,
    hash_password,
    require_admin,
    scan_rate_limiter,
    verify_password,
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
    "phishing_mime_sample.eml": "MIME Phishing (.eml)",
}


def _defang_value(value: str) -> str:
    return (
        value.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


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


def _record_audit(
    db: Session,
    *,
    username: str,
    role: str,
    action: str,
    target: str = "",
    detail: str = "",
    request: Request | None = None,
):
    client_ip = request.client.host if request and request.client else "unknown"
    db.add(
        AuditLog(
            username=username,
            role=role,
            action=action,
            target=target[:255],
            detail=detail[:500],
            ip_address=client_ip,
        )
    )
    db.commit()


def _persist_report_to_db(
    db: Session,
    *,
    report_id: str,
    report_data: dict,
    json_filename: str,
    txt_filename: str | None,
    created_by: str | None = None,
) -> ScanReport:
    existing = db.query(ScanReport).filter(ScanReport.id == report_id).first()
    if existing:
        return existing

    email_info = report_data.get("email_information") or {}
    auth_info = report_data.get("authentication") or {}
    risk = report_data.get("risk_assessment") or {}
    urls = report_data.get("extracted_urls") or []
    attachments = report_data.get("attachments") or []

    record = ScanReport(
        id=report_id,
        analyzed_file=report_data.get("analyzed_file", report_id),
        sender=email_info.get("sender", "Not found"),
        return_path=email_info.get("return_path", "Not found"),
        subject=email_info.get("subject", "Not found"),
        spf=str(auth_info.get("spf", "not found")),
        dkim=str(auth_info.get("dkim", "not found")),
        dmarc=str(auth_info.get("dmarc", "not found")),
        score=int(risk.get("score", 0)),
        email_indicator_score=int(risk.get("email_indicator_score", 0)),
        url_risk_contribution=int(risk.get("url_risk_contribution", 0)),
        classification=risk.get("classification", "LOW REVIEW PRIORITY"),
        url_count=len(urls),
        findings_count=len(report_data.get("security_findings") or []),
        attachment_count=len(attachments),
        json_filename=json_filename,
        txt_filename=txt_filename,
        report_json=json.dumps(report_data, ensure_ascii=False),
        created_by=created_by,
        generated_at=str(report_data.get("generated_at") or ""),
    )
    db.add(record)

    sender = email_info.get("sender")
    if sender and sender != "Not found":
        db.add(
            ExtractedIOC(
                report_id=report_id,
                ioc_type="sender",
                value=sender,
                defanged_value=_defang_value(sender),
            )
        )

    for domain_key in ("sender_domain", "return_path_domain"):
        dom = email_info.get(domain_key)
        if dom:
            db.add(
                ExtractedIOC(
                    report_id=report_id,
                    ioc_type="domain",
                    value=dom,
                    defanged_value=_defang_value(dom),
                )
            )

    for url in urls:
        db.add(
            ExtractedIOC(
                report_id=report_id,
                ioc_type="url",
                value=url,
                defanged_value=_defang_value(url),
            )
        )

    for att in attachments:
        sha256 = att.get("sha256")
        if sha256:
            db.add(
                ExtractedIOC(
                    report_id=report_id,
                    ioc_type="sha256",
                    value=sha256,
                    defanged_value=f"{sha256} ({att.get('filename', 'file')})",
                )
            )

    db.commit()
    db.refresh(record)
    return record


def initialize_app_state(database_url: str | None = None):
    """Initialize SQLite schema, seed default demo users, and index existing JSON reports."""
    if database_url is not None or not is_configured():
        configure_database(database_url)
    db = get_session()
    try:
        demo_analyst_pass = os.getenv("PHISHGUARD_DEMO_ANALYST_PASS", "Analyst@123!")
        demo_admin_pass = os.getenv("PHISHGUARD_DEMO_ADMIN_PASS", "Admin@123!")

        if not db.query(User).filter(User.username == "analyst").first():
            db.add(
                User(
                    username="analyst",
                    email="analyst@phishguard.local",
                    hashed_password=hash_password(demo_analyst_pass),
                    role="analyst",
                )
            )
        if not db.query(User).filter(User.username == "admin").first():
            db.add(
                User(
                    username="admin",
                    email="admin@phishguard.local",
                    hashed_password=hash_password(demo_admin_pass),
                    role="admin",
                )
            )
        db.commit()

        if REPORTS_DIR.exists():
            for json_path in REPORTS_DIR.glob("email_report_*.json"):
                report_id = json_path.stem
                if db.query(ScanReport.id).filter(ScanReport.id == report_id).first():
                    continue
                try:
                    data = json.loads(json_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                txt_path = json_path.with_suffix(".txt")
                _persist_report_to_db(
                    db,
                    report_id=report_id,
                    report_data=data,
                    json_filename=json_path.name,
                    txt_filename=txt_path.name if txt_path.exists() else None,
                    created_by="imported",
                )
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    initialize_app_state()
    yield


app = FastAPI(
    title="PhishGuard Security API",
    description="REST API for PhishGuard email forensics, URL threat intelligence, SQLite IOC indexing, and JWT RBAC.",
    version="3.3.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.get("/api/health")
def health_check(db: Session = Depends(get_db)):
    reports_count = db.query(ScanReport).count()
    iocs_count = db.query(ExtractedIOC).count()
    return {
        "status": "ok",
        "service": "PhishGuard Security API",
        "version": "3.3.0",
        "reports_count": reports_count,
        "iocs_count": iocs_count,
        "database": "sqlite",
    }


@app.post("/api/auth/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register_user(payload: UserRegisterRequest, request: Request, db: Session = Depends(get_db)):
    auth_rate_limiter.check(request, bucket="auth")

    existing = (
        db.query(User)
        .filter(or_(User.username == payload.username, User.email == payload.email))
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="Username or email already registered.")

    user = User(
        username=payload.username,
        email=payload.email,
        hashed_password=hash_password(payload.password),
        role="analyst",  # Public registration is strictly analyst-only
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    _record_audit(
        db,
        username=user.username,
        role=user.role,
        action="USER_REGISTER",
        target=user.username,
        detail="Registered new analyst account",
        request=request,
    )

    token = create_access_token(user.username, user.role)
    return TokenResponse(
        access_token=token,
        user=UserProfile(
            id=user.id,
            username=user.username,
            email=user.email,
            role=user.role,
            created_at=user.created_at,
        ),
    )


@app.post("/api/auth/login", response_model=TokenResponse)
def login_user(payload: UserLoginRequest, request: Request, db: Session = Depends(get_db)):
    auth_rate_limiter.check(request, bucket="auth")

    user = db.query(User).filter(User.username == payload.username, User.is_active.is_(True)).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        _record_audit(
            db,
            username=payload.username,
            role="anonymous",
            action="LOGIN_FAILED",
            target=payload.username,
            detail="Invalid username or password",
            request=request,
        )
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    _record_audit(
        db,
        username=user.username,
        role=user.role,
        action="LOGIN_SUCCESS",
        target=user.username,
        detail="Issued JWT session token",
        request=request,
    )

    token = create_access_token(user.username, user.role)
    return TokenResponse(
        access_token=token,
        user=UserProfile(
            id=user.id,
            username=user.username,
            email=user.email,
            role=user.role,
            created_at=user.created_at,
        ),
    )


@app.get("/api/auth/me", response_model=UserProfile)
def get_me(current_user: User = Depends(get_current_user)):
    return UserProfile(
        id=current_user.id,
        username=current_user.username,
        email=current_user.email,
        role=current_user.role,
        created_at=current_user.created_at,
    )


@app.get("/api/samples", response_model=list[SampleEmail])
def list_samples(_user: User = Depends(get_current_user)):
    if not SAMPLES_DIR.exists():
        return []

    sample_paths = sorted(
        list(SAMPLES_DIR.glob("*.txt")) + list(SAMPLES_DIR.glob("*.eml")),
        key=lambda p: p.name,
    )
    samples: list[SampleEmail] = []
    for path in sample_paths:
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
def scan_email_endpoint(
    payload: EmailScanRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan_rate_limiter.check(request, bucket="scan")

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
        report_data = json.loads(saved["json"].read_text(encoding="utf-8"))
        _persist_report_to_db(
            db,
            report_id=saved["json"].stem,
            report_data=report_data,
            json_filename=saved["json"].name,
            txt_filename=saved["txt"].name,
            created_by=current_user.username,
        )

    _record_audit(
        db,
        username=current_user.username,
        role=current_user.role,
        action="EMAIL_SCAN",
        target=source_name,
        detail=f"Score {report_data['risk_assessment']['score']}/100 ({report_data['risk_assessment']['classification']})",
        request=request,
    )

    return EmailScanResponse(report=report_data, saved_files=saved_files)


@app.post("/api/scan/email/upload", response_model=EmailScanResponse)
async def upload_and_scan_email(
    request: Request,
    file: UploadFile = File(...),
    save_report: bool = Form(True),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan_rate_limiter.check(request, bucket="scan")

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
        _persist_report_to_db(
            db,
            report_id=saved["json"].stem,
            report_data=report_data,
            json_filename=saved["json"].name,
            txt_filename=saved["txt"].name,
            created_by=current_user.username,
        )

    _record_audit(
        db,
        username=current_user.username,
        role=current_user.role,
        action="EMAIL_UPLOAD_SCAN",
        target=source_name,
        detail=f"Score {report_data['risk_assessment']['score']}/100",
        request=request,
    )

    return EmailScanResponse(report=report_data, saved_files=saved_files)


@app.post("/api/scan/url", response_model=UrlScanResponse)
def scan_url_endpoint(
    payload: UrlScanRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    scan_rate_limiter.check(request, bucket="scan")

    url = payload.url.strip()
    if not validate_url(url):
        raise HTTPException(
            status_code=400,
            detail="Invalid URL. Provide a valid absolute HTTP or HTTPS URL without embedded credentials.",
        )

    result = check_url(url)
    _record_audit(
        db,
        username=current_user.username,
        role=current_user.role,
        action="URL_SCAN",
        target=_defang_value(url),
        detail=f"Verdict: {result.get('verdict', 'error')}",
        request=request,
    )
    return UrlScanResponse(url=url, valid=True, result=result)


@app.get("/api/reports", response_model=list[ReportSummary])
def list_reports(
    q: str = Query(default="", max_length=120),
    priority: str = Query(default="ALL", max_length=20),
    limit: int = Query(default=200, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    query = db.query(ScanReport)

    p = priority.strip().upper()
    if p in ("HIGH", "MEDIUM", "LOW"):
        query = query.filter(ScanReport.classification.ilike(f"%{p}%"))

    term = q.strip()
    if term:
        like_term = f"%{term}%"
        query = query.filter(
            or_(
                ScanReport.analyzed_file.ilike(like_term),
                ScanReport.sender.ilike(like_term),
                ScanReport.subject.ilike(like_term),
            )
        )

    rows = (
        query.order_by(ScanReport.generated_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return [
        ReportSummary(
            id=row.id,
            json_filename=row.json_filename,
            txt_filename=row.txt_filename,
            generated_at=row.generated_at,
            analyzed_file=row.analyzed_file,
            sender=row.sender,
            subject=row.subject,
            score=row.score,
            classification=row.classification,
            url_count=row.url_count,
            findings_count=row.findings_count,
            attachment_count=row.attachment_count,
            email_indicator_score=row.email_indicator_score,
            url_risk_contribution=row.url_risk_contribution,
            spf=row.spf,
            dkim=row.dkim,
            dmarc=row.dmarc,
            created_by=row.created_by,
        )
        for row in rows
    ]


@app.get("/api/reports/{report_id}")
def get_report(
    report_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    json_path = _resolve_report_path(report_id, "json")
    clean_id = json_path.stem

    row = db.query(ScanReport).filter(ScanReport.id == clean_id).first()
    if row:
        try:
            return json.loads(row.report_json)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=500, detail=f"Corrupt stored report JSON: {exc}") from exc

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
    _user: User = Depends(get_current_user),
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
def delete_report(
    report_id: str,
    request: Request,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_admin),
):
    json_path = _resolve_report_path(report_id, "json")
    txt_path = _resolve_report_path(report_id, "txt")
    clean_id = json_path.stem

    row = db.query(ScanReport).filter(ScanReport.id == clean_id).first()
    if not row and not json_path.exists() and not txt_path.exists():
        raise HTTPException(status_code=404, detail="Report not found.")

    deleted: list[str] = []
    if row:
        db.delete(row)
        db.commit()
        deleted.append(f"db:{clean_id}")
    if json_path.exists():
        json_path.unlink()
        deleted.append(json_path.name)
    if txt_path.exists():
        txt_path.unlink()
        deleted.append(txt_path.name)

    _record_audit(
        db,
        username=admin_user.username,
        role=admin_user.role,
        action="REPORT_DELETE",
        target=clean_id,
        detail="Deleted scan report and associated IOCs",
        request=request,
    )

    return {"deleted": deleted}


@app.get("/api/iocs", response_model=list[IOCRecordResponse])
def search_iocs(
    q: str = Query(default="", max_length=200),
    ioc_type: str = Query(default="ALL", max_length=20),
    limit: int = Query(default=150, ge=1, le=500),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    query = db.query(ExtractedIOC, ScanReport).join(
        ScanReport, ExtractedIOC.report_id == ScanReport.id
    )

    kind = ioc_type.strip().lower()
    if kind in ("url", "domain", "sender", "sha256"):
        query = query.filter(ExtractedIOC.ioc_type == kind)

    term = q.strip()
    if term:
        like_term = f"%{term}%"
        query = query.filter(
            or_(
                ExtractedIOC.value.ilike(like_term),
                ExtractedIOC.defanged_value.ilike(like_term),
                ScanReport.analyzed_file.ilike(like_term),
            )
        )

    rows = query.order_by(ScanReport.generated_at.desc(), ExtractedIOC.id.desc()).limit(limit).all()
    return [
        IOCRecordResponse(
            id=ioc.id,
            report_id=ioc.report_id,
            ioc_type=ioc.ioc_type,
            value=ioc.value,
            defanged_value=ioc.defanged_value,
            analyzed_file=report.analyzed_file,
            classification=report.classification,
            generated_at=report.generated_at,
        )
        for ioc, report in rows
    ]


@app.get("/api/audit", response_model=list[AuditLogResponse])
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
):
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
    return [
        AuditLogResponse(
            id=row.id,
            username=row.username,
            role=row.role,
            action=row.action,
            target=row.target,
            detail=row.detail,
            ip_address=row.ip_address,
            created_at=row.created_at,
        )
        for row in rows
    ]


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
