"""Track the elapsed window of offline work across concurrent scan workers."""

import time
from contextlib import contextmanager

Windows = dict[str, list[float]]


def merge_windows(windows: Windows, incoming: Windows) -> None:
    for task, (started, ended) in incoming.items():
        if task in windows:
            earlier, later = windows[task]
            windows[task] = [min(earlier, started), max(later, ended)]
        else:
            windows[task] = [started, ended]


def add_totals(totals: dict, incoming: dict) -> None:
    for task, amount in (incoming or {}).items():
        totals[task] = totals.get(task, 0) + amount


class ScanTiming:
    """Elapsed windows (first start to last end) plus busy seconds and checked parts per task.

    Busy seconds are summed over every measured call, so across concurrent workers they show where scan time goes;
    checked counts how many parts (a file, or one member of an archive, document or database) each step handled.
    """

    def __init__(self) -> None:
        self.windows: Windows = {}
        self.busy: dict[str, float] = {}
        self.checked: dict[str, int] = {}

    def count(self, task: str, amount: int = 1) -> None:
        self.checked[task] = self.checked.get(task, 0) + amount

    @contextmanager
    def measure(self, *tasks: str):
        started = time.time()
        tick = time.monotonic()
        window = [started, started]
        try:
            yield window
        finally:
            elapsed = time.monotonic() - tick
            window[1] = started + elapsed
            merge_windows(self.windows, {task: window for task in tasks})
            add_totals(self.busy, {task: elapsed for task in tasks})
