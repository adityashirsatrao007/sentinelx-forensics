"""Forensic report endpoints.

Handles PDF report generation, retrieval, and download.
"""

import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import get_db
from app.models.analysis import Analysis
from app.models.schemas import ReportGenerateRequest, ReportResponse

logger = logging.getLogger("sentinelx.api.reports")
settings = get_settings()

router = APIRouter()


@router.get("/{report_id}", response_model=ReportResponse)
async def get_report(
    report_id: str,
    db: Session = Depends(get_db),
) -> ReportResponse:
    """Retrieve metadata for a generated forensic report.

    Args:
        report_id: UUID of the report.

    Returns:
        Report metadata including status and file path.

    Raises:
        404: If no report with the given ID exists.
    """
    report_path = settings.REPORTS_DIR / f"{report_id}.pdf"
    if not report_path.exists():
        raise HTTPException(status_code=404, detail="Report not found")

    return ReportResponse(
        id=report_id,
        analysis_id=0,
        status="completed",
        file_path=str(report_path),
        created_at=datetime.fromtimestamp(report_path.stat().st_ctime, tz=timezone.utc),
    )


@router.post("/generate", response_model=ReportResponse, status_code=201)
async def generate_report(
    request: ReportGenerateRequest,
    db: Session = Depends(get_db),
) -> ReportResponse:
    """Generate a PDF forensic report for a completed analysis.

    The report includes email headers, authentication results, score
    breakdown, IoC list, and MITRE ATT&CK mapping.

    Returns:
        201 Created with report metadata and download path.

    Raises:
        404: If the referenced analysis does not exist.
        500: If PDF generation fails.
    """
    analysis = db.query(Analysis).filter(Analysis.id == request.analysis_id).first()
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")

    report_id = str(uuid.uuid4())
    report_path = settings.REPORTS_DIR / f"{report_id}.pdf"

    try:
        from app.services.report_service import generate_pdf_report

        generate_pdf_report(
            analysis=analysis,
            output_path=report_path,
            include_headers=request.include_headers,
            include_iocs=request.include_iocs,
            include_mitre=request.include_mitre,
            include_map=request.include_map,
        )
    except Exception as exc:
        logger.exception("PDF generation failed for analysis %d", request.analysis_id)
        raise HTTPException(status_code=500, detail=f"Report generation failed: {exc}") from exc

    return ReportResponse(
        id=report_id,
        analysis_id=request.analysis_id,
        status="completed",
        file_path=str(report_path),
        created_at=datetime.now(timezone.utc),
    )


@router.get("/{report_id}/download")
async def download_report(
    report_id: str,
) -> FileResponse:
    """Download the generated PDF report.

    Returns:
        The PDF file as an octet-stream download.

    Raises:
        404: If the report file does not exist.
    """
    report_path = settings.REPORTS_DIR / f"{report_id}.pdf"
    if not report_path.exists():
        raise HTTPException(status_code=404, detail="Report not found")

    return FileResponse(
        path=report_path,
        media_type="application/pdf",
        filename=f"sentinelx-report-{report_id}.pdf",
    )
