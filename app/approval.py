"""Internal prototype only. Caller identity is not authenticated here."""
import sqlite3
from contextlib import closing
from uuid import uuid4
from time import time

class ApprovalStore:
    def __init__(self, path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY, status TEXT NOT NULL,
                expires REAL NOT NULL, reviewer TEXT, decided REAL)""")

    def create(self, ttl_seconds=900):
        if not isinstance(ttl_seconds, int) or not 1 <= ttl_seconds <= 86400:
            raise ValueError("Invalid expiry")
        identifier = uuid4().hex
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO approvals VALUES (?, 'pending', ?, NULL, NULL)",
                       (identifier, time() + ttl_seconds))
        return identifier

    def decide(self, identifier, reviewer, decision):
        if decision not in ("approved", "rejected"):
            raise ValueError("Invalid decision")
        if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer) > 100:
            raise ValueError("Invalid reviewer")
        with closing(sqlite3.connect(self.path)) as db, db:
            now = time()
            cursor = db.execute("""UPDATE approvals SET status=?, reviewer=?, decided=?
                WHERE id=? AND status='pending' AND expires>?""",
                (decision, reviewer.strip(), now, identifier, now))
            return cursor.rowcount == 1

    def status(self, identifier):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT status, expires FROM approvals WHERE id=?",
                             (identifier,)).fetchone()
        if row is None:
            return None
        return "expired" if row[0] == "pending" and row[1] <= time() else row[0]
