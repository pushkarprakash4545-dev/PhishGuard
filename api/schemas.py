"""Pydantic request and response models for the PhishGuard API."""

from typing import Any, Optional
from pydantic import BaseModel, Field


class UserRegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    email: str = Field(..., min_length=5, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)


class UserLoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class UserProfile(BaseModel):
    id: int
    username: str
    email: str
    role: str
    created_at: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserProfile


class EmailScanRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=1_000_000, description="Raw email headers and body")
    filename: str = Field(default="pasted_email.txt", min_length=1, max_length=120)
    save_report: bool = Field(default=True, description="Whether to persist JSON/TXT reports and database record")


class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="Absolute HTTP or HTTPS URL to investigate")


class SavedFilesResponse(BaseModel):
    json_file: str = Field(..., alias="json")
    txt_file: str = Field(..., alias="txt")

    model_config = {"populate_by_name": True}


class EmailScanResponse(BaseModel):
    report: dict[str, Any]
    saved_files: Optional[SavedFilesResponse] = None


class UrlScanResponse(BaseModel):
    url: str
    valid: bool
    result: dict[str, Any]


class ReportSummary(BaseModel):
    id: str
    json_filename: str
    txt_filename: Optional[str] = None
    generated_at: Optional[str] = None
    analyzed_file: str
    sender: str
    subject: str = "Not found"
    score: int
    classification: str
    url_count: int
    findings_count: int = 0
    attachment_count: int = 0
    email_indicator_score: int = 0
    url_risk_contribution: int = 0
    spf: str = "not found"
    dkim: str = "not found"
    dmarc: str = "not found"
    created_by: Optional[str] = None


class IOCRecordResponse(BaseModel):
    id: int
    report_id: str
    ioc_type: str
    value: str
    defanged_value: str
    analyzed_file: str
    classification: str
    generated_at: str


class AuditLogResponse(BaseModel):
    id: int
    username: str
    role: str
    action: str
    target: str
    detail: str
    ip_address: str
    created_at: str


class SampleEmail(BaseModel):
    id: str
    filename: str
    label: str
    content: str
