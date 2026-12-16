"""Live progress reporting with coverage percentage and ETA.

Uses `rich` when it is installed and the output is a real terminal (works on
Linux, macOS and Windows alike). Falls back to plain, periodic stdout lines —
with a manually computed ETA — when rich is missing or output is redirected,
so the pipeline still reports progress in logs and CI.
"""

import sys
import time

try:
    from rich.console import Console
    from rich.progress import (
        Progress, SpinnerColumn, BarColumn, TextColumn,
        TimeElapsedColumn, TimeRemainingColumn, MofNCompleteColumn,
    )
    _RICH = True
except ImportError:  # rich not installed
    _RICH = False


def _fmt_eta(seconds: float) -> str:
    if seconds is None or seconds < 0:
        return "--:--"
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:d}:{m:02d}:{s:02d}" if h else f"{m:d}:{s:02d}"


class _PlainTask:
    """Fallback task: prints a line every few updates with %, count and ETA."""

    def __init__(self, description: str, total: int):
        self.description = description
        self.total = max(total, 0)
        self.completed = 0
        self.start = time.time()
        self._last_print = 0.0
        self._print(force=True)

    def advance(self, n: int = 1, suffix: str = ""):
        self.completed += n
        now = time.time()
        if now - self._last_print >= 1.0 or self.completed >= self.total:
            self._print(suffix=suffix)
            self._last_print = now

    def _print(self, suffix: str = "", force: bool = False):
        elapsed = time.time() - self.start
        if self.total:
            pct = 100.0 * self.completed / self.total
            rate = self.completed / elapsed if elapsed > 0 and self.completed else 0
            eta = (self.total - self.completed) / rate if rate else None
            line = (f"    {self.description}: {self.completed}/{self.total} "
                    f"({pct:5.1f}%) ETA {_fmt_eta(eta)}")
        else:
            line = f"    {self.description}: {self.completed}"
        if suffix:
            line += f" | {suffix}"
        print(line, flush=True)


class ProgressReporter:
    """Phase + per-item progress with ETA. Safe to use as a context manager."""

    N_PHASES = 7

    def __init__(self, enabled: bool = True):
        self.use_rich = bool(_RICH and enabled and sys.stdout.isatty())
        self.plain = enabled and not self.use_rich
        self._progress = None
        self._console = None
        self._findings = 0
        if self.use_rich:
            self._console = Console()
            self._progress = Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                MofNCompleteColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                TextColumn("•"),
                TimeElapsedColumn(),
                TextColumn("ETA"),
                TimeRemainingColumn(),
                console=self._console,
                transient=False,
            )

    def __enter__(self):
        if self._progress is not None:
            self._progress.start()
        return self

    def __exit__(self, *exc):
        if self._progress is not None:
            self._progress.stop()
        return False

    # -- phase + status -------------------------------------------------
    def phase(self, idx: int, title: str):
        msg = f"[Phase {idx}/{self.N_PHASES}] {title}"
        if self.use_rich:
            self._console.rule(f"[bold cyan]{msg}")
        else:
            print(f"\n{msg}", flush=True)

    def note(self, message: str):
        if self.use_rich:
            self._console.print(f"  [dim]{message}[/dim]")
        else:
            print(f"  {message}", flush=True)

    def set_findings(self, n: int):
        self._findings = n

    # -- iteration with coverage + ETA ---------------------------------
    def track(self, seq, description: str, total: int = None):
        """Yield items from `seq` while updating a progress bar with ETA."""
        if total is None:
            try:
                total = len(seq)
            except TypeError:
                total = 0

        if self.use_rich:
            task_id = self._progress.add_task(description, total=total)
            try:
                for item in seq:
                    yield item
                    self._progress.update(
                        task_id, advance=1,
                        description=f"{description} (findings: {self._findings})",
                    )
            finally:
                self._progress.update(task_id, completed=total)
        elif self.plain:
            task = _PlainTask(description, total)
            for item in seq:
                yield item
                task.advance(1, suffix=f"findings: {self._findings}")
        else:
            for item in seq:
                yield item

    def advance_mapped(self, futures_iter, total: int, description: str):
        """Like track(), but drives a bar from an iterator of completed futures.

        Yields each completed future as it arrives.
        """
        if self.use_rich:
            task_id = self._progress.add_task(description, total=total)
            try:
                for fut in futures_iter:
                    yield fut
                    self._progress.update(
                        task_id, advance=1,
                        description=f"{description} (findings: {self._findings})",
                    )
            finally:
                self._progress.update(task_id, completed=total)
        elif self.plain:
            task = _PlainTask(description, total)
            for fut in futures_iter:
                yield fut
                task.advance(1, suffix=f"findings: {self._findings}")
        else:
            for fut in futures_iter:
                yield fut
