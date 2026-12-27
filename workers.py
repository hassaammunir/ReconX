"""Background execution: Qt threads around the async orchestrator and blocking analysis functions."""
from __future__ import annotations

import logging
import traceback

from PySide6.QtCore import QThread, Signal

from app.core.orchestrator import Orchestrator

log = logging.getLogger("reconx.ui.workers")


class AssessmentWorker(QThread):
    """Runs one assessment; every orchestrator event is re-emitted as a Qt signal (thread-safe)."""

    event = Signal(dict)
    failed = Signal(str)
    finished_ok = Signal(int)

    def __init__(self, project_id: int, name: str, mode: str, modules: list[str], overrides: dict, parent=None):
        super().__init__(parent)
        self.kw = dict(project_id=project_id, name=name, mode=mode, modules=modules, overrides=overrides)
        self.orchestrator = Orchestrator()

    def run(self):
        try:
            aid = self.orchestrator.run_sync(**self.kw, emit=self.event.emit)
            self.finished_ok.emit(aid)
        except Exception as e:
            log.exception("assessment failed")
            self.failed.emit(f"{type(e).__name__}: {e}")

    def cancel(self):
        self.orchestrator.cancel()


class TaskWorker(QThread):
    """Runs any blocking callable off the UI thread."""

    result = Signal(object)
    error = Signal(str)

    def __init__(self, fn, *args, parent=None, **kwargs):
        super().__init__(parent)
        self.fn, self.args, self.kwargs = fn, args, kwargs

    def run(self):
        try:
            self.result.emit(self.fn(*self.args, **self.kwargs))
        except Exception as e:
            log.error("task failed: %s", traceback.format_exc())
            self.error.emit(f"{type(e).__name__}: {e}")


_running: set[QThread] = set()


def wait_all(timeout_ms: int = 10000) -> None:
    """Block until background tasks finish (called on application quit to avoid destroying running threads)."""
    for w in list(_running):
        w.wait(timeout_ms)


def run_task(fn, *args, on_result=None, on_error=None, **kwargs) -> TaskWorker:
    """Start a TaskWorker and keep a reference until it finishes (prevents premature garbage collection)."""
    w = TaskWorker(fn, *args, **kwargs)
    if on_result:
        w.result.connect(on_result)
    if on_error:
        w.error.connect(on_error)
    _running.add(w)
    w.finished.connect(lambda: _running.discard(w))
    w.start()
    return w
