"""Celery task entry points. Tasks carry only IDs; state lives in PostgreSQL."""

from __future__ import annotations

import os
import socket
import threading

import redis
from celery.signals import task_prerun, worker_ready, worker_shutdown
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger
from app.db.base import utcnow
from app.db.session import platform_session
from app.models import SchedulerState, WorkerHeartbeat
from app.monitoring import jobs
from app.workers.celery_app import celery_app

log = get_logger(__name__)
configure_logging()

_stop = threading.Event()


def _beat_loop(name: str, queues: list[str]) -> None:
    settings = get_settings()
    started = utcnow()
    r = redis.Redis.from_url(settings.redis_url, socket_timeout=2)
    while not _stop.is_set():
        try:
            with platform_session() as s:
                stmt = pg_insert(WorkerHeartbeat).values(
                    worker_name=name, hostname=socket.gethostname(), pid=os.getpid(), queues=queues,
                    started_at=started, last_seen_at=utcnow(), info={},
                )
                s.execute(stmt.on_conflict_do_update(
                    index_elements=["worker_name"],
                    set_={"last_seen_at": stmt.excluded.last_seen_at, "queues": stmt.excluded.queues,
                          "pid": stmt.excluded.pid},
                ))
                s.commit()
            r.setex(f"cw:worker:{name}", settings.worker_heartbeat_seconds * 3, utcnow().isoformat())
        except Exception:  # noqa: BLE001
            log.warning("worker_heartbeat_failed", worker=name)
        _stop.wait(settings.worker_heartbeat_seconds)


@worker_ready.connect
def _start_heartbeat(sender=None, **_: object) -> None:
    queues = sorted(q.name for q in sender.app.amqp.queues.consume_from.values()) if sender else []
    name = sender.hostname if sender else jobs.worker_name()
    threading.Thread(target=_beat_loop, args=(name, queues), daemon=True).start()


@task_prerun.connect
def _integration_keys(**_: object) -> None:
    """Integration keys set in Admin > Configuration (re-read at most every 30 s)."""
    from app.services import integrations

    integrations.refresh_if_due()


@worker_shutdown.connect
def _stop_heartbeat(**_: object) -> None:
    _stop.set()


@celery_app.task(name="cw.run_scan_job", acks_late=True)
def run_scan_job(job_id: str) -> str | None:
    return jobs.run_job(job_id)


@celery_app.task(name="cw.schedule_due")
def schedule_due() -> dict:
    stats = jobs.schedule_due()
    _record_scheduler("schedule_due", stats)
    return stats


@celery_app.task(name="cw.recover_stale_jobs")
def recover_stale_jobs() -> dict:
    stats = jobs.recover_stale_jobs()
    from app.services import remediation_ops

    with platform_session() as s:
        stats["remediation_interrupted"] = remediation_ops.recover_interrupted(s)
        s.commit()
    _record_scheduler("recover_stale_jobs", stats)
    return stats


@celery_app.task(name="cw.dispatch_notifications")
def dispatch_notifications() -> dict:
    from app.services.notifications import dispatch_due

    with platform_session() as s:
        return dispatch_due(s)


@celery_app.task(name="cw.scheduler_heartbeat")
def scheduler_heartbeat() -> None:
    _record_scheduler("beat", {})


@celery_app.task(name="cw.retention_cleanup")
def retention_cleanup() -> dict:
    from app.services.retention import run_retention

    with platform_session() as s:
        stats = run_retention(s)
        s.commit()
    _record_scheduler("retention_cleanup", stats)
    return stats


@celery_app.task(name="cw.subscription_maintenance")
def subscription_maintenance() -> dict:
    from app.services.billing import run_subscription_maintenance

    with platform_session() as s:
        stats = run_subscription_maintenance(s)
        s.commit()
    _record_scheduler("subscription_maintenance", stats)
    return stats


@celery_app.task(name="cw.investigate")
def investigate(investigation_id: str) -> str:
    """Entry-point investigation (services/investigation.py); runs on the checks queue (internet access)."""
    import uuid as _uuid

    from app.services import investigation

    with platform_session() as s:
        inv = investigation.run(s, _uuid.UUID(investigation_id))
        s.commit()
        return inv.status


@celery_app.task(name="cw.audit_anchor")
def audit_anchor() -> dict:
    from app.services import audit_anchor as anchors

    with platform_session() as s:
        result = anchors.publish(s)
        s.commit()
    _record_scheduler("audit_anchor", result)
    return result


@celery_app.task(name="cw.rules_selftest")
def rules_selftest() -> dict:
    from app.monitoring.selftest import run_selftest

    with platform_session() as s:
        stats = run_selftest(s)
        s.commit()
    _record_scheduler("rules_selftest", stats)
    return stats


@celery_app.task(name="cw.vuln_intel_refresh")
def vuln_intel_refresh() -> dict:
    """Daily vulnerability intelligence refresh (app/vulnintel); runs on the checks queue (internet access)."""
    from app.vulnintel.service import refresh_all

    with platform_session() as s:
        stats = refresh_all(s)
        s.commit()
    _record_scheduler("vuln_intel_refresh", stats)
    return stats


@celery_app.task(name="cw.wordfence_sync")
def wordfence_sync(attempt: int = 0) -> dict:
    """Download the Wordfence feed and re-evaluate all websites (after a key is saved; automatic retries after a
    rate limit or outage). Runs on the checks queue."""
    from app.vulnintel.service import sync_wordfence

    with platform_session() as s:
        result = sync_wordfence(s, attempt)
        s.commit()
    return {k: v for k, v in result.items() if k != "missing_fields"}


@celery_app.task(name="cw.vuln_evaluate_website")
def vuln_evaluate_website(website_id: str) -> dict:
    """Re-classify one website's components now (requested from its Software & vulnerabilities tab)."""
    import uuid as _uuid

    from app.models import Website
    from app.vulnintel.service import evaluate_website

    with platform_session() as s:
        website = s.get(Website, _uuid.UUID(website_id))
        if website is None:
            return {"state": "gone"}
        stats = evaluate_website(s, website, fetch=True)
        s.commit()
        return stats


@celery_app.task(name="cw.security_scores")
def security_scores() -> dict:
    """Daily security score for every website (history; picks up incident closures, outages, certificates)."""
    from app.security.posture import record_all

    with platform_session() as s:
        stats = record_all(s)
        s.commit()
    _record_scheduler("security_scores", stats)
    return stats


# Daily jobs that must not be skipped when the server was off at their scheduled time (power cuts): if the last
# run is older than this, the catch-up task starts them as soon as the scheduler is running again.
DAILY_CATCH_UP = {"retention_cleanup": "cw.retention_cleanup", "audit_anchor": "cw.audit_anchor",
                  "rules_selftest": "cw.rules_selftest", "vuln_intel_refresh": "cw.vuln_intel_refresh",
                  "security_scores": "cw.security_scores"}
DAILY_QUEUES = {"rules_selftest": "checks", "vuln_intel_refresh": "checks"}
CATCH_UP_AFTER_HOURS = 26


@celery_app.task(name="cw.catch_up_daily")
def catch_up_daily() -> dict:
    from datetime import timedelta

    from sqlalchemy import select

    started = []
    now = utcnow()
    with platform_session() as s:
        state = {r.name: r for r in s.execute(select(SchedulerState)).scalars()}
    for name, task in DAILY_CATCH_UP.items():
        last = state.get(name)
        dispatched = state.get(f"catch_up:{name}")
        overdue = last is None or last.last_run_at < now - timedelta(hours=CATCH_UP_AFTER_HOURS)
        recently_started = dispatched is not None and dispatched.last_run_at > now - timedelta(hours=3)
        if overdue and not recently_started and last is not None:  # never-run jobs wait for their normal time
            celery_app.send_task(task, queue=DAILY_QUEUES.get(name, "default"))
            _record_scheduler(f"catch_up:{name}", {"reason": "missed its scheduled run", "last_run_at": last.last_run_at.isoformat()})
            log.warning("daily_job_catch_up", job=name, last_run_at=last.last_run_at.isoformat())
            started.append(name)
    return {"started": started}


def _record_scheduler(name: str, result: dict) -> None:
    with platform_session() as s:
        stmt = pg_insert(SchedulerState).values(name=name, last_run_at=utcnow(), last_result=result)
        s.execute(stmt.on_conflict_do_update(index_elements=["name"],
                                             set_={"last_run_at": stmt.excluded.last_run_at,
                                                   "last_result": stmt.excluded.last_result}))
        s.commit()

