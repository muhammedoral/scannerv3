from celery import Celery

from app.config import settings

celery_app = Celery(
    "scanner",
    broker=settings.redis_url,
    include=["app.tasks"],
)

celery_app.conf.update(
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
)
