"""Celery application configuration for async task processing.

Configures the Celery worker with Redis as the message broker and
defines periodic beat schedules for recurring forensic tasks.
"""

from celery import Celery
from celery.schedules import crontab

from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "sentinelx_forensics",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
    include=["app.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=100,
    result_expires=3600,
    task_soft_time_limit=300,
    task_time_limit=600,
)

celery_app.conf.beat_schedule = {
    "cleanup-old-analyses": {
        "task": "app.tasks.cleanup_old_analyses",
        "schedule": crontab(hour=3, minute=0),
        "options": {"queue": "default"},
    },
    "refresh-domain-intel-cache": {
        "task": "app.tasks.refresh_domain_intel",
        "schedule": crontab(hour="*/6", minute=15),
        "options": {"queue": "default"},
    },
    "update-geoip-database": {
        "task": "app.tasks.update_geoip_db",
        "schedule": crontab(day_of_week=0, hour=2, minute=0),
        "options": {"queue": "default"},
    },
}
