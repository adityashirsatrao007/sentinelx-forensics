"""SQLAlchemy ORM models for SentinelX Forensics.

Defines the relational schema for analyses, campaigns, and indicators
of compromise (IoCs). All models inherit from Base in database.py.
"""

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def _utcnow() -> datetime:
    """Return current UTC time. Used as default for timestamp columns."""
    return datetime.now(timezone.utc)


class Analysis(Base):
    """Represents a single email forensic analysis.

    Stores the full result of running an email through the SentinelX
    pipeline — from raw EML ingestion through scoring, geolocation,
    authentication checks, and MITRE ATT&CK mapping.
    """

    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email_from: Mapped[str] = mapped_column(String(320), index=True, nullable=False)
    email_to: Mapped[str] = mapped_column(String(320), nullable=False)
    subject: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    received_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    raw_eml_path: Mapped[str] = mapped_column(String(1024), nullable=False)

    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    verdict: Mapped[str] = mapped_column(String(20), default="unknown", index=True)

    nlp_score: Mapped[float] = mapped_column(Float, default=0.0)
    auth_score: Mapped[float] = mapped_column(Float, default=0.0)
    domain_score: Mapped[float] = mapped_column(Float, default=0.0)
    ip_score: Mapped[float] = mapped_column(Float, default=0.0)
    graph_score: Mapped[float] = mapped_column(Float, default=0.0)

    origin_ip: Mapped[Optional[str]] = mapped_column(String(45), nullable=True, index=True)
    origin_country: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    origin_city: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    origin_lat: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    origin_lng: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    spf_result: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    dkim_result: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    dmarc_result: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)

    mitre_mapping: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)

    iocs: Mapped[List["IoC"]] = relationship(
        "IoC", back_populates="analysis", cascade="all, delete-orphan"
    )
    campaigns: Mapped[List["Campaign"]] = relationship(
        "Campaign", secondary="campaign_emails", back_populates="emails"
    )

    def __repr__(self) -> str:
        return (
            f"<Analysis id={self.id} from={self.email_from!r} "
            f"verdict={self.verdict!r} risk={self.risk_score}>"
        )


class Campaign(Base):
    """Groups related analyses into a suspected phishing campaign.

    A campaign is identified when multiple emails share common IoCs,
    sender patterns, or infrastructure.
    """

    __tablename__ = "campaigns"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    email_count: Mapped[int] = mapped_column(Integer, default=0)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    threat_level: Mapped[str] = mapped_column(String(20), default="low", index=True)

    emails: Mapped[List["Analysis"]] = relationship(
        "Analysis", secondary="campaign_emails", back_populates="campaigns"
    )

    def __repr__(self) -> str:
        return (
            f"<Campaign id={self.id} name={self.name!r} "
            f"threat={self.threat_level!r} count={self.email_count}>"
        )


class CampaignEmail(Base):
    """Association table linking campaigns to analyses."""

    __tablename__ = "campaign_emails"

    campaign_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("campaigns.id", ondelete="CASCADE"), primary_key=True
    )
    analysis_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("analyses.id", ondelete="CASCADE"), primary_key=True
    )

    __table_args__ = (
        UniqueConstraint("campaign_id", "analysis_id", name="uq_campaign_analysis"),
    )


class IoC(Base):
    """Indicator of Compromise extracted during analysis.

    Each IoC is tied to a specific analysis and categorised by type
    (IP, domain, URL, hash). The context field stores a JSON blob
    describing where/how the IoC was found.
    """

    __tablename__ = "iocs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    analysis_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("analyses.id", ondelete="CASCADE"), index=True
    )
    type: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(2048), nullable=False, index=True)
    context: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    analysis: Mapped["Analysis"] = relationship("Analysis", back_populates="iocs")

    __table_args__ = (
        UniqueConstraint("analysis_id", "type", "value", name="uq_ioc_per_analysis"),
    )

    def __repr__(self) -> str:
        return f"<IoC id={self.id} type={self.type!r} value={self.value!r}>"
