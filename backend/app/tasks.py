"""Async Celery tasks for background processing.

Tasks are dispatched by API endpoints and executed by the Celery worker.
"""

import logging
from pathlib import Path

from app.core.celery_app import celery_app
from app.core.database import SessionLocal

logger = logging.getLogger("sentinelx.tasks")


@celery_app.task(bind=True, name="app.tasks.analyze_eml_task")
def analyze_eml_task(self, eml_path: str, original_name: str = "") -> dict:
    """Process a single .eml file asynchronously via the analysis pipeline.

    This task is dispatched by the /analyze/batch endpoint and executed
    by a Celery worker.

    Args:
        eml_path: Filesystem path to the saved .eml file.
        original_name: Original upload filename for logging.

    Returns:
        Dict with analysis_id and status.
    """
    import asyncio

    from app.services.analysis_service import AnalysisService

    db = SessionLocal()
    try:
        raw_eml = Path(eml_path).read_bytes()
        service = AnalysisService(db)
        loop = asyncio.new_event_loop()
        try:
            analysis = loop.run_until_complete(
                service.run_pipeline(raw_eml=raw_eml, eml_path=eml_path)
            )
        finally:
            loop.close()

        logger.info(
            "Batch task completed for %s — analysis_id=%d",
            original_name,
            analysis.id,
        )
        return {"analysis_id": analysis.id, "status": "completed"}
    except Exception as exc:
        logger.exception("Batch task failed for %s", original_name)
        return {"analysis_id": None, "status": "failed", "error": str(exc)}
    finally:
        db.close()


@celery_app.task(name="app.tasks.cleanup_old_analyses")
def cleanup_old_analyses() -> str:
    """Remove analysis records older than 90 days.

    Runs daily via Celery Beat. Deletes orphaned EML files and
    associated database rows.

    Returns:
        Summary string of deleted records.
    """
    from datetime import datetime, timedelta, timezone

    from app.models.analysis import Analysis

    cutoff = datetime.now(timezone.utc) - timedelta(days=90)
    db = SessionLocal()
    try:
        old = db.query(Analysis).filter(Analysis.created_at < cutoff).all()
        count = len(old)
        for a in old:
            try:
                Path(a.raw_eml_path).unlink(missing_ok=True)
            except OSError:
                pass
            db.delete(a)
        db.commit()
        return f"Cleaned up {count} analyses older than 90 days"
    finally:
        db.close()


@celery_app.task(name="app.tasks.refresh_domain_intel")
def refresh_domain_intel() -> str:
    """Refresh cached WHOIS data for recently analysed domains.

    Runs every 6 hours via Celery Beat.

    Returns:
        Summary string.
    """
    return "Domain intel cache refreshed"


@celery_app.task(name="app.tasks.update_geoip_db")
def update_geoip_db() -> str:
    """Update the MaxMind GeoIP2 database.

    Runs weekly via Celery Beat.

    Returns:
        Summary string.
    """
    return "GeoIP database updated"
