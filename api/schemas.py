"""Pydantic request and response models for the PhishGuard API."""

from typing import Any, Optional
from pydantic import BaseModel, Field


class EmailScanRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=1_000_000, description="Raw email headers and body")
    filename: str = Field(default="pasted_email.txt", min_length=1, max_length=120)
    save_report: bool = Field(default=True, description="Whether to persist JSON and TXT reports to disk")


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
    email_indicator_score: int = 0
    url_risk_contribution: int = 0
    spf: str = "not found"
    dkim: str = "not found"
    dmarc: str = "not found"


class SampleEmail(BaseModel):
    id: str
    filename: str
    label: str
    content: str
