"""Background tasks, so hashing, import, PCAP parsing and PDF building never freeze the window.

Rules (CLAUDE.md 16.5):
- The window (UI thread) only READS the database. Every write runs here as a Task.
- Each Task opens its own SQLite connection: connections can't be shared between threads.
- One worker thread: tasks queue and run in order, which keeps the activity log predictable.
"""

import traceback
from collections.abc import Callable

from PyQt6.QtCore import QObject, QRunnable, QThreadPool, pyqtSignal

from forensics_app.core import db
from forensics_app.core.errors import ForensicsError


class TaskSignals(QObject):
    """What a Task reports back; Qt delivers these on the UI thread."""

    progress = pyqtSignal(int)
    finished = pyqtSignal(object)
    failed = pyqtSignal(str)


class Task(QRunnable):
    """Run fn(conn, *args, **kwargs) on the worker thread with its own connection."""

    def __init__(self, fn: Callable, args: tuple, kwargs: dict, with_progress: bool):
        super().__init__()
        self.fn, self.args, self.kwargs = fn, args, kwargs
        self.with_progress = with_progress
        self.signals = TaskSignals()
        self.error: Exception | None = None

    def run(self) -> None:
        """Called by the thread pool; never lets an exception escape the thread."""
        conn = None
        try:
            conn = db.connect()
            if self.with_progress:
                self.kwargs["progress_cb"] = self.signals.progress.emit
            result = self.fn(conn, *self.args, **self.kwargs)
        except ForensicsError as exc:  # expected: closed case, duplicate, failed check...
            self.error = exc
            self.signals.failed.emit(str(exc))
        except Exception as exc:
            traceback.print_exc()
            self.error = exc
            self.signals.failed.emit(f"Unexpected error: {type(exc).__name__}: {exc}")
        else:
            self.signals.finished.emit(result)
        finally:
            if conn is not None:
                conn.close()


class TaskRunner(QObject):
    """Queues Tasks on one worker thread; tells the window when it is busy and how far along."""

    busy_changed = pyqtSignal(bool, str)  # (busy?, message for the status bar)
    progress = pyqtSignal(int)  # 0-100 from tasks that report it
    failed = pyqtSignal(str)  # failures without their own handler

    def __init__(self) -> None:
        super().__init__()
        self.pool = QThreadPool()
        self.pool.setMaxThreadCount(1)
        self._pending: dict[TaskSignals, tuple[Task, Callable | None, Callable | None]] = {}

    def run(
        self,
        message: str,
        fn: Callable,
        *args: object,
        on_done: Callable | None = None,
        on_failed: Callable | None = None,
        with_progress: bool = False,
        **kwargs: object,
    ) -> Task:
        """Queue fn(conn, *args, **kwargs). Callbacks run on the UI thread.

        on_done(result); on_failed(message, exception). with_progress passes progress_cb.
        """
        task = Task(fn, args, kwargs, with_progress)
        task.setAutoDelete(False)
        # Bound methods of this QObject (UI thread) make Qt queue the calls onto the UI thread.
        task.signals.finished.connect(self._on_finished)
        task.signals.failed.connect(self._on_failed)
        task.signals.progress.connect(self.progress)
        self._pending[task.signals] = (task, on_done, on_failed)
        self.busy_changed.emit(True, message)
        self.pool.start(task)
        return task

    def _take(self, signals: QObject) -> tuple[Task, Callable | None, Callable | None]:
        """Forget a finished task and report idle when the queue is empty."""
        entry = self._pending.pop(signals)
        if not self._pending:
            self.busy_changed.emit(False, "")
        return entry

    def _on_finished(self, result: object) -> None:
        _, on_done, _ = self._take(self.sender())
        if on_done:
            on_done(result)

    def _on_failed(self, message: str) -> None:
        task, _, on_failed = self._take(self.sender())
        if on_failed:
            on_failed(message, task.error)
        else:
            self.failed.emit(message)

    def is_busy(self) -> bool:
        """True while any task is queued or running."""
        return bool(self._pending)

    def wait(self) -> None:
        """Block until queued tasks finish (when closing the window)."""
        self.pool.waitForDone()
