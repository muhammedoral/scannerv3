from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Domain(Base):
    __tablename__ = "domains"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    hostname: Mapped[str] = mapped_column(String(253), unique=True, index=True)
    verification_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    challenge_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)

    scans: Mapped[list["Scan"]] = relationship(back_populates="domain")


class DomainAccess(Base):
    __tablename__ = "domain_access"

    domain_id: Mapped[str] = mapped_column(
        ForeignKey("domains.id", ondelete="CASCADE"), primary_key=True
    )
    owner_key_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pending_owner_key_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    domain_id: Mapped[str] = mapped_column(ForeignKey("domains.id"), index=True)
    target_url: Mapped[str] = mapped_column(String(512))
    notify_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sector_profile: Mapped[str] = mapped_column(String(32), default="general")
    risk_owner: Mapped[str] = mapped_column(String(120), default="Sistem Yöneticisi")
    asset_criticality: Mapped[str] = mapped_column(String(24), default="standard")
    pii_role: Mapped[str] = mapped_column(String(24), default="none")
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(24), default="queued", index=True)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )

    domain: Mapped[Domain] = relationship(back_populates="scans")


class ScanReport(Base):
    __tablename__ = "scan_reports"

    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    results: Mapped[dict] = mapped_column(JSON)


class ConfigRevision(Base):
    """ISO/IEC 27002:2022 Madde 8.8, 8.13, 8.19 ve 8.32 uyumlu yapılandırma yedek & sürüm kaydı."""

    __tablename__ = "config_revisions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    domain_id: Mapped[str] = mapped_column(
        ForeignKey("domains.id", ondelete="CASCADE"), index=True
    )
    filename: Mapped[str] = mapped_column(String(128))
    config_type: Mapped[str] = mapped_column(String(32))
    version_number: Mapped[int] = mapped_column(Integer, default=1)
    action_type: Mapped[str] = mapped_column(String(24), default="original")
    parent_revision_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    sha256_hash: Mapped[str] = mapped_column(String(64))
    applied_rules: Mapped[list] = mapped_column(JSON, default=list)
    diff_text: Mapped[str] = mapped_column(Text, default="")
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True
    )
    actor_hash: Mapped[str] = mapped_column(String(64), index=True)
    client_ip: Mapped[str] = mapped_column(String(64), index=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    outcome: Mapped[str] = mapped_column(String(24), default="allowed")
    hostname: Mapped[str | None] = mapped_column(String(253), nullable=True, index=True)
    scan_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    detail: Mapped[str] = mapped_column(Text)
    metadata_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)