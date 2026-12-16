"""Atomic, cross-process request accounting for one live-web scan.

The ledger stores counters only. A SQLite transaction reserves a request before
the proxy opens the upstream connection, so concurrent campaign branches and
proxy sidecars cannot each spend the full scan allowance.
"""

from __future__ import annotations

import sqlite3
import os
import time
from contextlib import closing
from pathlib import Path
from collections.abc import Callable


class RequestBudgetLedger:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.path.parent.chmod(0o700)
        except OSError:
            pass
        with closing(self._connect()) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS request_budget ("
                "singleton INTEGER PRIMARY KEY CHECK(singleton = 1), requests INTEGER NOT NULL)"
            )
            db.execute("INSERT OR IGNORE INTO request_budget(singleton, requests) VALUES (1, 0)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS request_rate ("
                "bucket TEXT PRIMARY KEY, tokens REAL NOT NULL, updated REAL NOT NULL)"
            )
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(str(self.path), timeout=30, isolation_level=None)
        db.execute("PRAGMA busy_timeout=30000")
        return db

    def reserve(
        self,
        host: str,
        *,
        rate_limit_rps: float,
        max_requests: int | None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> tuple[bool, int, str | None]:
        """Reserve a globally and per-host rate-limited request atomically.

        Returns ``(reserved, total, reason)``. When a rate bucket is empty the
        reservation waits and retries; a total-budget denial returns at once.
        """

        rate = max(0.1, float(rate_limit_rps))
        capacity = max(1.0, rate)
        buckets = ("global", f"host:{host}")
        while True:
            if cancel_check is not None:
                try:
                    if not cancel_check():
                        return False, self.snapshot(max_requests)["used"] or 0, "request cancelled"
                except Exception:
                    return False, self.snapshot(max_requests)["used"] or 0, "request cancelled"
            wait_for = 0.0
            now = time.time()
            with closing(self._connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                total = int(db.execute("SELECT requests FROM request_budget WHERE singleton = 1").fetchone()[0])
                if max_requests is not None and total >= max_requests:
                    db.execute("COMMIT")
                    return False, total, "scan request budget reached"

                states: list[tuple[str, float, float]] = []
                for bucket in buckets:
                    row = db.execute("SELECT tokens, updated FROM request_rate WHERE bucket = ?", (bucket,)).fetchone()
                    tokens, updated = (capacity, now) if row is None else (float(row[0]), float(row[1]))
                    tokens = min(capacity, tokens + max(0.0, now - updated) * rate)
                    states.append((bucket, tokens, now))
                    if tokens < 1.0:
                        wait_for = max(wait_for, (1.0 - tokens) / rate)

                if wait_for > 0:
                    for bucket, tokens, updated in states:
                        db.execute(
                            "INSERT INTO request_rate(bucket, tokens, updated) VALUES (?, ?, ?) "
                            "ON CONFLICT(bucket) DO UPDATE SET tokens=excluded.tokens, updated=excluded.updated",
                            (bucket, tokens, updated),
                        )
                    db.execute("COMMIT")
                else:
                    for bucket, tokens, updated in states:
                        db.execute(
                            "INSERT INTO request_rate(bucket, tokens, updated) VALUES (?, ?, ?) "
                            "ON CONFLICT(bucket) DO UPDATE SET tokens=excluded.tokens, updated=excluded.updated",
                            (bucket, tokens - 1.0, updated),
                        )
                    total += 1
                    db.execute("UPDATE request_budget SET requests = ? WHERE singleton = 1", (total,))
                    db.execute("COMMIT")
                    return True, total, None
            time.sleep(max(0.001, min(wait_for, 0.1)))

    def snapshot(self, max_requests: int | None = None) -> dict[str, int | None]:
        with closing(self._connect()) as db:
            row = db.execute("SELECT requests FROM request_budget WHERE singleton = 1").fetchone()
        used = int(row[0]) if row else 0
        return {
            "used": used,
            "limit": max_requests,
            "remaining": max(0, max_requests - used) if max_requests is not None else None,
        }
