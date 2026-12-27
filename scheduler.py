"""Continuous monitoring scheduler: stores schedules and decides which reassessments are due.

Used by the desktop UI (a QTimer polls ``due_schedules``) and by the headless monitor
(``python main.py --monitor``) suitable for running under systemd / tmux on Kali.
"""
from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timedelta, timezone

from app.database.db import Database

log = logging.getLogger("reconx.scheduler")
FMT = "%Y-%m-%d %H:%M:%S"


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def add_schedule(db: Database, project_id: int, interval_hours: float, mode: str, modules: list[str] | None = None,
                 start_now: bool = False) -> int:
    nxt = _now() if start_now else _now() + timedelta(hours=interval_hours)
    return db.execute("""INSERT INTO monitoring_schedules(project_id, interval_hours, mode, modules_json, next_run, enabled)
                         VALUES(?,?,?,?,?,1)""", (project_id, interval_hours, mode, json.dumps(modules or []),
                                                  nxt.strftime(FMT)))


def list_schedules(db: Database) -> list[dict]:
    return db.query("""SELECT s.*, p.name AS project_name FROM monitoring_schedules s
                       JOIN projects p ON p.id=s.project_id ORDER BY s.next_run""")


def set_enabled(db: Database, schedule_id: int, enabled: bool) -> None:
    db.execute("UPDATE monitoring_schedules SET enabled=? WHERE id=?", (int(enabled), schedule_id))


def delete_schedule(db: Database, schedule_id: int) -> None:
    db.execute("DELETE FROM monitoring_schedules WHERE id=?", (schedule_id,))


def due_schedules(db: Database) -> list[dict]:
    now = _now().strftime(FMT)
    return db.query("SELECT * FROM monitoring_schedules WHERE enabled=1 AND next_run<=?", (now,))


def mark_started(db: Database, schedule: dict) -> None:
    nxt = _now() + timedelta(hours=float(schedule["interval_hours"]))
    db.execute("UPDATE monitoring_schedules SET last_run=?, next_run=? WHERE id=?",
               (_now().strftime(FMT), nxt.strftime(FMT), schedule["id"]))


def run_headless_monitor(db: Database, poll_seconds: int = 60) -> None:
    """Blocking loop: run due reassessments one after another (Ctrl+C to stop)."""
    from app.core.orchestrator import Orchestrator
    log.info("Headless monitor started; polling every %ss", poll_seconds)
    while True:
        for s in due_schedules(db):
            mark_started(db, s)
            name = f"Scheduled reassessment {_now().strftime('%Y-%m-%d %H:%M')}"
            try:
                aid = Orchestrator(db).run_sync(project_id=s["project_id"], name=name, mode=s["mode"],
                                                modules=json.loads(s["modules_json"]) or None)
                log.info("Scheduled assessment #%s finished", aid)
            except Exception:
                log.exception("Scheduled assessment for project %s failed", s["project_id"])
        time.sleep(poll_seconds)
