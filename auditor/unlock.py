"""Optional unlock password for the dashboard. Without one, the dashboard is passwordless.

The Argon2 hash is kept in the owner-only state folder (state/unlock-password.json), which the dashboard service
can write. New audit and Delete all keep it. If the password is forgotten, `auditor clear-password` run in a
terminal on this computer removes it.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from datetime import datetime, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .config import Paths, read_json, write_json

FILE = "unlock-password.json"
MINIMUM, MAXIMUM = 8, 256
HASHER = PasswordHasher()


def current(paths: Paths) -> str | None:
    """Only an absent file means passwordless. An empty digest blocks login until local recovery."""
    missing = object()
    try:
        data = read_json(paths.state / FILE, missing)
    except (OSError, ValueError):
        return ""
    if data is missing:
        return None
    digest = data.get("argon2") if isinstance(data, dict) else None
    return digest if isinstance(digest, str) and digest.startswith("$argon2") else ""


def required(paths: Paths) -> bool:
    return current(paths) is not None


def check_length(password: str) -> None:
    if not MINIMUM <= len(password) <= MAXIMUM:
        raise ValueError(f"The password must have {MINIMUM} to {MAXIMUM} characters.")


def set_password(paths: Paths, password: str) -> None:
    check_length(password)
    paths.prepare()
    write_json(paths.state / FILE, {"argon2": HASHER.hash(password),
                                    "set": datetime.now(timezone.utc).isoformat(timespec="seconds")})


def clear(paths: Paths) -> bool:
    try:
        (paths.state / FILE).unlink()
        return True
    except FileNotFoundError:
        return False


def verify(paths: Paths, password: str | None) -> bool:
    """True when no password is set, or when the supplied one matches."""
    digest = current(paths)
    if digest is None:
        return True
    if not digest or not password or len(password) > MAXIMUM:
        return False
    try:
        return HASHER.verify(digest, password)
    except (VerificationError, InvalidHashError):
        return False


class Limiter:
    """At most 6 failed password attempts per address and 30 in total in any 5 minutes."""

    WINDOW, PER_ADDRESS, TOTAL = 300, 6, 30

    def __init__(self):
        self.failures: deque[tuple[float, str]] = deque()
        self.lock = threading.Lock()

    def _trim(self, now: float) -> None:
        while self.failures and now - self.failures[0][0] > self.WINDOW:
            self.failures.popleft()

    def blocked(self, address: str) -> bool:
        with self.lock:
            self._trim(time.monotonic())
            return (len(self.failures) >= self.TOTAL
                    or sum(ip == address for _, ip in self.failures) >= self.PER_ADDRESS)

    def failed(self, address: str) -> None:
        with self.lock:
            now = time.monotonic()
            self._trim(now)
            self.failures.append((now, address))
