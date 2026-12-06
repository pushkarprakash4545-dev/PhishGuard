"""SQLAlchemy ORM models for users, scan reports, IOCs, and audit logs."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from .database import Base


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(120), unique=True, nullable=False)
    hashed_password = Column(String(256), nullable=False)
    role = Column(String(20), nullable=False, default="analyst")  # "analyst" | "admin"
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(String(64), nullable=False, default=_utc_iso)


class ScanReport(Base):
    __tablename__ = "scan_reports"

    id = Column(String(180), primary_key=True, index=True)
    analyzed_file = Column(String(255), nullable=False)
    sender = Column(String(255), nullable=False, default="Not found", index=True)
    return_path = Column(String(255), nullable=False, default="Not found")
    subject = Column(String(500), nullable=False, default="Not found")
    spf = Column(String(32), nullable=False, default="not found")
    dkim = Column(String(32), nullable=False, default="not found")
    dmarc = Column(String(32), nullable=False, default="not found")
    score = Column(Integer, nullable=False, default=0, index=True)
    email_indicator_score = Column(Integer, nullable=False, default=0)
    url_risk_contribution = Column(Integer, nullable=False, default=0)
    classification = Column(String(64), nullable=False, default="LOW REVIEW PRIORITY", index=True)
    url_count = Column(Integer, nullable=False, default=0)
    findings_count = Column(Integer, nullable=False, default=0)
    attachment_count = Column(Integer, nullable=False, default=0)
    json_filename = Column(String(255), nullable=False)
    txt_filename = Column(String(255), nullable=True)
    report_json = Column(Text, nullable=False)
    created_by = Column(String(64), nullable=True)
    generated_at = Column(String(64), nullable=False, index=True)

    iocs = relationship(
        "ExtractedIOC",
        back_populates="report",
        cascade="all, delete-orphan",
    )


class ExtractedIOC(Base):
    __tablename__ = "extracted_iocs"

    id = Column(Integer, primary_key=True, index=True)
    report_id = Column(
        String(180),
        ForeignKey("scan_reports.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    ioc_type = Column(String(32), nullable=False, index=True)
    value = Column(String(1024), nullable=False, index=True)
    defanged_value = Column(String(1024), nullable=False)

    report = relationship("ScanReport", back_populates="iocs")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), nullable=False, index=True)
    role = Column(String(20), nullable=False, default="anonymous")
    action = Column(String(64), nullable=False, index=True)
    target = Column(String(255), nullable=False, default="")
    detail = Column(String(500), nullable=False, default="")
    ip_address = Column(String(64), nullable=False, default="unknown")
    created_at = Column(String(64), nullable=False, default=_utc_iso, index=True)
