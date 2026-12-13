"""Background tasks, so hashing, PCAP parsing and PDF building never freeze the window.

Rules:
- The window (UI thread) only READS the database. Every write runs here as a Task.
- Each Task opens its own SQLite connection: connections can't be shared between threads.
- One worker thread: tasks queue and run in order, which keeps the activity log predictable.
"""

import traceback
from collections.abc import Callable
from pathlib import Path

from PyQt6.QtCore import QObject, QRunnable, QThreadPool, pyqtSignal

from forensics_app.core import db


class TaskSignals(QObject):
    """Signals a Task sends back to the UI thread (Qt queues them across threads)."""

    done = pyqtSignal(object)
    failed = pyqtSignal(str)


class Task(QRunnable):
    """Run fn(conn, *args, **kwargs) on a worker thread with a fresh connection."""

    def __init__(self, db_path: Path, fn: Callable, *args, **kwargs):
        super().__init__()
        self.db_path, self.fn, self.args, self.kwargs = db_path, fn, args, kwargs
        self.signals = TaskSignals()

    def run(self) -> None:
        conn = None
        try:
            conn = db.connect(self.db_path)
            result = self.fn(conn, *self.args, **self.kwargs)
        except ValueError as exc:  # core's way of saying "not allowed" (closed case, duplicate...)
            self.signals.failed.emit(str(exc))
        except Exception as exc:
            traceback.print_exc()
            self.signals.failed.emit(f"Unexpected error: {type(exc).__name__}: {exc}")
        else:
            self.signals.done.emit(result)
        finally:
            if conn is not None:
                conn.close()


class TaskRunner(QObject):
    """Queues Tasks on a single worker thread and reports when it is busy."""

    busy_changed = pyqtSignal(bool, str)  # (busy?, message for the status bar)
    failed = pyqtSignal(str)  # failures without their own handler

    def __init__(self, db_path: Path):
        super().__init__()
        self.db_path = db_path
        self.pool = QThreadPool()
        self.pool.setMaxThreadCount(1)
        self._pending: list[Task] = []  # keeps Python objects alive until the task finishes

    def run(
        self,
        message: str,
        fn: Callable,
        *args,
        on_done: Callable | None = None,
        on_failed: Callable | None = None,
        **kwargs,
    ) -> Task:
        """Queue fn(conn, *args, **kwargs).

        on_done(result) / on_failed(message) are called on the UI thread when it finishes.
        """
        task = Task(self.db_path, fn, *args, **kwargs)
        task.setAutoDelete(False)
        task.signals.done.connect(lambda result: self._finish(task, on_done, result))
        task.signals.failed.connect(
            lambda msg: self._finish(task, on_failed or self.failed.emit, msg)
        )
        self._pending.append(task)
        self.busy_changed.emit(True, message)
        self.pool.start(task)
        return task

    def _finish(self, task: Task, callback: Callable | None, value) -> None:
        self._pending.remove(task)
        if not self._pending:
            self.busy_changed.emit(False, "")
        if callback:
            callback(value)

    def is_busy(self) -> bool:
        return bool(self._pending)

    def wait(self) -> None:
        """Block until queued tasks finish (used when closing the window, and in tests)."""
        self.pool.waitForDone()
