"""Dashboard data endpoints.

Provides aggregated statistics, recent analyses, and geolocation
data points for the frontend dashboard and map visualisation.
"""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.analysis import Analysis, Campaign
from app.models.schemas import (
    AnalysisListResponse,
    AnalysisResponse,
    AuthenticationResult,
    CampaignResponse,
    DashboardStats,
    GeoLocation,
    IoCResponse,
    MapDataPoint,
    MapDataResponse,
    ScoreBreakdown,
)

logger = logging.getLogger("sentinelx.api.dashboard")
router = APIRouter()


def _analysis_to_response(analysis: Analysis) -> AnalysisResponse:
    """Map an Analysis ORM instance to the API response schema."""
    return AnalysisResponse(
        id=analysis.id,
        email_from=analysis.email_from,
        email_to=analysis.email_to,
        subject=analysis.subject,
        received_at=analysis.received_at,
        risk_score=analysis.risk_score,
        verdict=analysis.verdict,
        scores=ScoreBreakdown(
            nlp=analysis.nlp_score,
            auth=analysis.auth_score,
            domain=analysis.domain_score,
            ip=analysis.ip_score,
            graph=analysis.graph_score,
        ),
        geolocation=GeoLocation(
            ip=analysis.origin_ip,
            country=analysis.origin_country,
            city=analysis.origin_city,
            latitude=analysis.origin_lat,
            longitude=analysis.origin_lng,
        ),
        authentication=AuthenticationResult(
            spf=analysis.spf_result,
            dkim=analysis.dkim_result,
            dmarc=analysis.dmarc_result,
        ),
        mitre_mapping=analysis.mitre_mapping,
        iocs=[
            IoCResponse(id=ioc.id, type=ioc.type, value=ioc.value, context=ioc.context)
            for ioc in analysis.iocs
        ],
        created_at=analysis.created_at,
        updated_at=analysis.updated_at,
    )


@router.get("/stats", response_model=DashboardStats)
async def get_stats(db: Session = Depends(get_db)) -> DashboardStats:
    """Aggregate key metrics across all analyses.

    Returns counts broken down by verdict, number of active campaigns,
    and the average risk score across all analyses.
    """
    total = db.query(func.count(Analysis.id)).scalar() or 0

    verdict_counts = dict(
        db.query(Analysis.verdict, func.count(Analysis.id))
        .group_by(Analysis.verdict)
        .all()
    )

    active_campaigns = (
        db.query(func.count(Campaign.id))
        .filter(Campaign.threat_level.in_(["medium", "high", "critical"]))
        .scalar()
        or 0
    )

    avg_score = db.query(func.avg(Analysis.risk_score)).scalar() or 0.0

    return DashboardStats(
        total_analyses=total,
        phishing_count=verdict_counts.get("phishing", 0),
        safe_count=verdict_counts.get("safe", 0),
        suspicious_count=verdict_counts.get("suspicious", 0),
        malicious_count=verdict_counts.get("malicious", 0),
        active_campaigns=active_campaigns,
        avg_risk_score=round(float(avg_score), 4),
    )


@router.get("/recent", response_model=AnalysisListResponse)
async def get_recent(
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    page_size: int = Query(20, ge=1, le=100, description="Items per page"),
    db: Session = Depends(get_db),
) -> AnalysisListResponse:
    """Return the most recent analyses with pagination.

    Results are ordered by creation time, newest first.
    """
    total = db.query(func.count(Analysis.id)).scalar() or 0
    offset = (page - 1) * page_size

    analyses = (
        db.query(Analysis)
        .order_by(Analysis.created_at.desc())
        .offset(offset)
        .limit(page_size)
        .all()
    )

    pages = max(1, (total + page_size - 1) // page_size)

    return AnalysisListResponse(
        items=[_analysis_to_response(a) for a in analyses],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get("/map-data", response_model=MapDataResponse)
async def get_map_data(db: Session = Depends(get_db)) -> MapDataResponse:
    """Return all analyses with valid geolocation for map visualisation.

    Only analyses that have non-null latitude and longitude are included.
    """
    analyses = (
        db.query(Analysis)
        .filter(Analysis.origin_lat.isnot(None), Analysis.origin_lng.isnot(None))
        .all()
    )

    points = [
        MapDataPoint(
            analysis_id=a.id,
            ip=a.origin_ip,
            country=a.origin_country,
            city=a.origin_city,
            latitude=a.origin_lat,
            longitude=a.origin_lng,
            verdict=a.verdict,
            risk_score=a.risk_score,
            email_from=a.email_from,
            subject=a.subject,
        )
        for a in analyses
    ]

    return MapDataResponse(points=points, total=len(points))
