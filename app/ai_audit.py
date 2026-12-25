"""Local audit prototype; no raw prompts, tokens or user identities."""
import sqlite3
import time
from contextlib import closing

EVENTS = frozenset({"input_blocked", "input_masked", "output_blocked", "output_masked", "query_completed"})

class AuditStore:
    def __init__(self, path):
        self.path = path

    def record(self, event):
        if event not in EVENTS:
            raise ValueError("Invalid audit event")
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS ai_audit (id INTEGER PRIMARY KEY, created REAL NOT NULL, event TEXT NOT NULL)")
            db.execute("INSERT INTO ai_audit(created,event) VALUES (?,?)", (time.time(), event))
            db.execute("DELETE FROM ai_audit WHERE created < ?", (time.time()-30*86400,))
            db.execute("DELETE FROM ai_audit WHERE id NOT IN (SELECT id FROM ai_audit ORDER BY id DESC LIMIT 10000)")

    def counts(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS ai_audit (id INTEGER PRIMARY KEY, created REAL NOT NULL, event TEXT NOT NULL)")
            db.execute("DELETE FROM ai_audit WHERE created < ?", (time.time()-30*86400,))
            return dict(db.execute("SELECT event, COUNT(*) FROM ai_audit GROUP BY event"))
