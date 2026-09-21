"""Pydantic schemas for API request and response validation.

All serialisation/deserialisation for the REST API goes through these
schemas. They enforce validation, documentation in /docs, and consistent
JSON shapes.
"""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class Verdict(str, Enum):
    """Possible analysis verdicts."""

    SAFE = "safe"
    SUSPICIOUS = "suspicious"
    PHISHING = "phishing"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"


class ThreatLevel(str, Enum):
    """Campaign threat levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Analysis schemas
# ---------------------------------------------------------------------------


class AnalysisCreate(BaseModel):
    """Schema for creating an analysis programmatically (non-upload)."""

    email_from: str = Field(..., max_length=320, description="Sender email address")
    email_to: str = Field(..., max_length=320, description="Recipient email address")
    subject: Optional[str] = Field(None, max_length=500)


class ScoreBreakdown(BaseModel):
    """Individual score components of an analysis."""

    nlp: float = Field(0.0, ge=0.0, le=1.0)
    auth: float = Field(0.0, ge=0.0, le=1.0)
    domain: float = Field(0.0, ge=0.0, le=1.0)
    ip: float = Field(0.0, ge=0.0, le=1.0)
    graph: float = Field(0.0, ge=0.0, le=1.0)


class GeoLocation(BaseModel):
    """Geolocation data extracted from email headers."""

    ip: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None


class AuthenticationResult(BaseModel):
    """Email authentication check results."""

    spf: Optional[str] = None
    dkim: Optional[str] = None
    dmarc: Optional[str] = None


class IoCResponse(BaseModel):
    """Single indicator of compromise."""

    id: int
    type: str
    value: str
    context: Optional[str] = None

    model_config = {"from_attributes": True}


class AnalysisResponse(BaseModel):
    """Full analysis result returned to the client."""

    id: int
    email_from: str
    email_to: str
    subject: Optional[str] = None
    received_at: Optional[datetime] = None
    risk_score: float
    verdict: str
    scores: ScoreBreakdown
    geolocation: Optional[GeoLocation] = None
    authentication: Optional[AuthenticationResult] = None
    mitre_mapping: Optional[str] = None
    iocs: List[IoCResponse] = []
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AnalysisListResponse(BaseModel):
    """Paginated list of analyses."""

    items: List[AnalysisResponse]
    total: int
    page: int
    page_size: int
    pages: int


class BatchAnalysisResponse(BaseModel):
    """Response for a batch analysis submission."""

    task_ids: List[str]
    message: str = "Analyses queued for processing"


# ---------------------------------------------------------------------------
# Report schemas
# ---------------------------------------------------------------------------


class ReportGenerateRequest(BaseModel):
    """Request body for PDF report generation."""

    analysis_id: int
    include_headers: bool = True
    include_iocs: bool = True
    include_mitre: bool = True
    include_map: bool = True


class ReportResponse(BaseModel):
    """Metadata for a generated report."""

    id: str
    analysis_id: int
    status: str
    file_path: Optional[str] = None
    created_at: datetime


# ---------------------------------------------------------------------------
# Dashboard schemas
# ---------------------------------------------------------------------------


class DashboardStats(BaseModel):
    """Aggregated statistics for the dashboard overview."""

    total_analyses: int = 0
    phishing_count: int = 0
    safe_count: int = 0
    suspicious_count: int = 0
    malicious_count: int = 0
    active_campaigns: int = 0
    avg_risk_score: float = 0.0


class MapDataPoint(BaseModel):
    """Single point for the geolocation map visualization."""

    analysis_id: int
    ip: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    latitude: float
    longitude: float
    verdict: str
    risk_score: float
    email_from: str
    subject: Optional[str] = None


class MapDataResponse(BaseModel):
    """Collection of map data points."""

    points: List[MapDataPoint]
    total: int


# ---------------------------------------------------------------------------
# Campaign schemas
# ---------------------------------------------------------------------------


class CampaignResponse(BaseModel):
    """Campaign summary returned to the client."""

    id: int
    name: str
    email_count: int
    first_seen: datetime
    last_seen: datetime
    threat_level: str
    related_analysis_ids: List[int] = []

    model_config = {"from_attributes": True}


# ---------------------------------------------------------------------------
# Auth schemas (placeholder)
# ---------------------------------------------------------------------------


class TokenResponse(BaseModel):
    """JWT token pair."""

    access_token: str
    token_type: str = "bearer"


class UserCreate(BaseModel):
    """User registration payload."""

    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("username")
    @classmethod
    def username_alphanumeric(cls, v: str) -> str:
        if not v.replace("_", "").replace("-", "").isalnum():
            raise ValueError("Username must be alphanumeric (underscores and hyphens allowed)")
        return v


class UserResponse(BaseModel):
    """Public user profile."""

    id: int
    username: str
    is_active: bool

    model_config = {"from_attributes": True}
