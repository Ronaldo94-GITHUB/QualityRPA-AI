"""Synthetic local workflow; decisions are simulated, not authenticated approvals."""
import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import closing
from uuid import uuid4
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal
from app.quality_triage import TriageInput, classificar

class WorkflowStart(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ocorrencia: TriageInput
    request_id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    ttl_seconds: int = Field(default=900, ge=1, le=3600, strict=True)

class WorkflowDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decisao: Literal["approved","rejected","cancelled"]

class WorkflowConflict(Exception):
    pass

# Salt and version are stored beside the digest. This is a replay fingerprint,
# not encryption or a substitute for protection of the local database.
_FINGERPRINT_VERSION = b"\x01"
_SALT_BYTES = 16
_DIGEST_BYTES = 32


def _canonical_request(data: WorkflowStart) -> bytes:
    return json.dumps(
        data.model_dump(mode="json", exclude={"request_id"}),
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")


def _fingerprint(data: bytes, salt: bytes) -> bytes:
    digest = hashlib.sha256(b"QualityRPA/workflow/v1\x00" + salt + data).digest()
    return _FINGERPRINT_VERSION + salt + digest


def _matches_fingerprint(stored, canonical: bytes) -> bool:
    if (not isinstance(stored, bytes)
            or len(stored) != 1 + _SALT_BYTES + _DIGEST_BYTES
            or stored[:1] != _FINGERPRINT_VERSION):
        # Legacy rows cannot establish the original payload. Never guess.
        return False
    salt = stored[1:1 + _SALT_BYTES]
    return secrets.compare_digest(stored, _fingerprint(canonical, salt))


class WorkflowStore:
    def __init__(self,path,clock=time.time):
        self.path,self.clock=path,clock
        with closing(sqlite3.connect(path)) as db, db:
            # The steady-state read path does not acquire a write lock.
            columns = {row[1] for row in db.execute("PRAGMA table_info(workflows)")}
            if "request_fingerprint" not in columns:
                db.execute("BEGIN IMMEDIATE")
                db.execute("""CREATE TABLE IF NOT EXISTS workflows (
                    id TEXT PRIMARY KEY, request_id TEXT UNIQUE NOT NULL,
                    priority TEXT NOT NULL, ttl INTEGER NOT NULL,
                    created REAL NOT NULL, expires REAL NOT NULL,
                    status TEXT NOT NULL, decided REAL,
                    request_fingerprint BLOB)""")
                # Another connection may have completed the migration while we waited.
                columns = {row[1] for row in db.execute("PRAGMA table_info(workflows)")}
                if "request_fingerprint" not in columns:
                    db.execute("ALTER TABLE workflows ADD COLUMN request_fingerprint BLOB")

    def start(self,data):
        canonical = _canonical_request(data)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT id,request_fingerprint FROM workflows WHERE request_id=?",
                (data.request_id,),
            ).fetchone()
            if row:
                if not _matches_fingerprint(row[1], canonical):
                    raise WorkflowConflict()
                return row[0]
            priority = classificar(data.ocorrencia).prioridade
            now = self.clock()
            identifier = uuid4().hex
            fingerprint = _fingerprint(canonical, secrets.token_bytes(_SALT_BYTES))
            db.execute("""INSERT INTO workflows
                (id,request_id,priority,ttl,created,expires,status,decided,request_fingerprint)
                VALUES (?,?,?,?,?,?,?,NULL,?)""",
                (identifier,data.request_id,priority,data.ttl_seconds,now,
                 now+data.ttl_seconds,"pending",fingerprint))
            return identifier

    def read(self,identifier):
        with closing(sqlite3.connect(self.path)) as db:
            row=db.execute("SELECT priority,status,expires FROM workflows WHERE id=?",(identifier,)).fetchone()
        if row is None:
            return None
        priority,status,expires=row
        if status=="pending" and expires<=self.clock():
            status="expired"
        return {"id":identifier,"prioridade":priority,"status":status,
                "modo":"simulacao_local","acao_autorizada":False,"execucao_autonoma":False}

    def decide(self,identifier,decision):
        if decision not in ("approved","rejected","cancelled"):
            raise ValueError("Invalid decision")
        with closing(sqlite3.connect(self.path)) as db, db:
            # Check expiry only after acquiring the write lock; a waiting
            # decision must not be accepted using its earlier timestamp.
            db.execute("BEGIN IMMEDIATE")
            now=self.clock()
            return db.execute("UPDATE workflows SET status=?,decided=? WHERE id=? AND status='pending' AND expires>?",
                              (decision,now,identifier,now)).rowcount==1

    def metrics(self):
        now=self.clock()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN")
            rows=db.execute("""SELECT CASE WHEN status='pending' AND expires<=? THEN 'expired' ELSE status END AS state,
                COUNT(*) FROM workflows GROUP BY state""",(now,)).fetchall()
            duration=db.execute("SELECT AVG(decided-created) FROM workflows WHERE decided IS NOT NULL").fetchone()[0]
        return {"estados":dict(rows),"tempo_medio_decisao_segundos":duration,"modo":"simulacao_local"}

    def history(self,status=None,priority=None,limit=100):
        if not 1<=limit<=500:
            raise ValueError("Invalid limit")
        now=self.clock()
        sql="""SELECT id,priority,created,expires,decided,
            CASE WHEN status='pending' AND expires<=? THEN 'expired' ELSE status END AS state
            FROM workflows"""
        args=[now]
        filters=[]
        if status is not None:
            filters.append("state=?")
            args.append(status)
        if priority is not None:
            filters.append("priority=?")
            args.append(priority)
        query="SELECT * FROM ("+sql+")"
        if filters:
            query+=" WHERE "+" AND ".join(filters)
        query+=" ORDER BY created DESC,id DESC LIMIT ?"
        args.append(limit)
        with closing(sqlite3.connect(self.path)) as db:
            rows=db.execute(query,args).fetchall()
        return [{"id":r[0],"prioridade":r[1],"criado_em":r[2],"expira_em":r[3],
                 "decidido_em":r[4],"status":r[5]} for r in rows]
