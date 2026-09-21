"""Email analysis endpoints.

Provides synchronous and batch analysis of .eml files, and retrieval
of analysis results by ID.
"""

import logging
import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.models.analysis import Analysis, IoC
from app.models.schemas import (
    AnalysisListResponse,
    AnalysisResponse,
    AuthenticationResult,
    BatchAnalysisResponse,
    GeoLocation,
    IoCResponse,
    ScoreBreakdown,
)
from app.services.analysis_service import AnalysisService
from app.utils.helpers import sha256_hash

logger = logging.getLogger("sentinelx.api.analyze")
settings = get_settings()

router = APIRouter()


def _analysis_to_response(analysis: Analysis) -> AnalysisResponse:
    """Map an Analysis ORM instance to the API response schema.

    Args:
        analysis: Database row for the analysis.

    Returns:
        Pydantic AnalysisResponse ready for JSON serialisation.
    """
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


@router.post("", response_model=AnalysisResponse, status_code=201)
async def analyze_email(
    file: UploadFile = File(..., description="Email .eml file to analyse"),
    db: Session = Depends(get_db),
) -> AnalysisResponse:
    """Analyse a single .eml file through the full SentinelX pipeline.

    Accepts a raw RFC-822 email file, runs it through parsing,
    authentication checks, NLP, relay tracing, geolocation, domain
    intelligence, scoring, and graph correlation.

    Returns:
        Complete analysis result with scores, IoCs, and verdict.

    Raises:
        400: If the file is not a valid .eml or exceeds size limit.
        500: If the analysis pipeline encounters an unrecoverable error.
    """
    if not file.filename or not file.filename.lower().endswith(".eml"):
        raise HTTPException(status_code=400, detail="Only .eml files are accepted")

    content = await file.read()
    if len(content) > settings.max_file_size_bytes:
        raise HTTPException(
            status_code=400,
            detail=f"File exceeds maximum size of {settings.MAX_FILE_SIZE_MB} MB",
        )

    eml_hash = sha256_hash(content)
    eml_path = settings.UPLOAD_DIR / f"{eml_hash}.eml"
    eml_path.write_bytes(content)

    service = AnalysisService(db)
    try:
        analysis = await service.run_pipeline(
            raw_eml=content,
            eml_path=str(eml_path),
        )
    except Exception as exc:
        logger.exception("Analysis pipeline failed for %s", file.filename)
        raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}") from exc

    return _analysis_to_response(analysis)


@router.post("/batch", response_model=BatchAnalysisResponse, status_code=202)
async def analyze_batch(
    files: list[UploadFile] = File(..., description="Multiple .eml files"),
    db: Session = Depends(get_db),
) -> BatchAnalysisResponse:
    """Queue multiple .eml files for asynchronous batch analysis.

    Each file is saved to disk and a Celery task is dispatched.
    The client receives a list of task IDs to poll for completion.

    Returns:
        202 Accepted with task IDs for each queued analysis.

    Raises:
        400: If any file is not a valid .eml.
    """
    from app.core.celery_app import celery_app

    task_ids: list[str] = []

    for upload in files:
        if not upload.filename or not upload.filename.lower().endswith(".eml"):
            raise HTTPException(
                status_code=400,
                detail=f"Only .eml files accepted — got {upload.filename}",
            )

        content = await upload.read()
        if len(content) > settings.max_file_size_bytes:
            raise HTTPException(
                status_code=400,
                detail=f"{upload.filename} exceeds {settings.MAX_FILE_SIZE_MB} MB limit",
            )

        eml_hash = sha256_hash(content)
        eml_path = settings.UPLOAD_DIR / f"{eml_hash}.eml"
        eml_path.write_bytes(content)

        task = celery_app.send_task(
            "app.tasks.analyze_eml_task",
            kwargs={"eml_path": str(eml_path), "original_name": upload.filename},
        )
        task_ids.append(task.id)

    return BatchAnalysisResponse(task_ids=task_ids)


@router.get("/{analysis_id}", response_model=AnalysisResponse)
async def get_analysis(
    analysis_id: int,
    db: Session = Depends(get_db),
) -> AnalysisResponse:
    """Retrieve a previously completed analysis by its database ID.

    Returns:
        Full analysis result.

    Raises:
        404: If no analysis with the given ID exists.
    """
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return _analysis_to_response(analysis)
