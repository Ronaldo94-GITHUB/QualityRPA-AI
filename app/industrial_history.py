"""Local demonstration history; no automatic capture of operational data."""
import sqlite3
import json
from contextlib import closing
from datetime import datetime, timezone
from uuid import uuid4
from pathlib import Path

class HistoryStore:
    def __init__(self, path: Path):
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS history (
                id TEXT PRIMARY KEY, created TEXT NOT NULL,
                kind TEXT NOT NULL, sector TEXT NOT NULL,
                equipment TEXT NOT NULL, result TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS history_filters ON history(kind, sector, equipment, created)")

    def save(self, kind, sector, equipment, result):
        if kind not in ("production", "maintenance", "quality"):
            raise ValueError("Invalid kind")
        if any(not isinstance(v, str) or not v.strip() or len(v)>100 for v in (sector,equipment)):
            raise ValueError("Invalid metadata")
        payload = json.dumps(result, allow_nan=False, ensure_ascii=False)
        if len(payload.encode("utf-8")) > 65536:
            raise ValueError("Result too large")
        identifier = uuid4().hex
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO history VALUES (?,?,?,?,?,?)",
                       (identifier, datetime.now(timezone.utc).isoformat(), kind,
                        sector.strip(), equipment.strip(), payload))
        return identifier

    def list(self, kind=None, sector=None, equipment=None, start=None, end=None, limit=100):
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("Invalid limit")
        clauses, args = [], []
        for column, value in (("kind",kind),("sector",sector),("equipment",equipment)):
            if value is not None:
                clauses.append(column+" = ?")
                args.append(value)
        for operator, value in ((">=",start),("<",end)):
            if value is not None:
                if value.tzinfo is None:
                    raise ValueError("Timezone required")
                clauses.append("created "+operator+" ?")
                args.append(value.astimezone(timezone.utc).isoformat())
        sql = "SELECT id, created, kind, sector, equipment, result FROM history"
        if clauses:
            sql += " WHERE "+" AND ".join(clauses)
        sql += " ORDER BY created DESC, id DESC LIMIT ?"
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(sql, (*args,limit)).fetchall()
        return [{"id":r[0],"created":r[1],"kind":r[2],"sector":r[3],
                 "equipment":r[4],"result":json.loads(r[5])} for r in rows]
