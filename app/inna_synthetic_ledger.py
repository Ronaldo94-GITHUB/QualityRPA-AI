"""Disposable SQLite ledger for synthetic-only service replay and event idempotency."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sqlite3

from app.inna_loss_contract import EVENT_PATTERN, decode_request, estimate_loss
from app.inna_service_auth import (
    AuthRejected, KEY_ID, TENANT_ID, ReplayGuard, SyntheticServiceVerifier,
    _epoch, _match,
)

APPLICATION_ID = 0x514C4F53  # Dedicated pilot identity; not an auth mechanism.
SCHEMA_VERSION = 1
TABLES = {"pilot_meta", "nonce_claims", "loss_events"}
MAX_CAPACITY = 4096


class LedgerUnavailable(RuntimeError):
    def __init__(self):
        super().__init__("Synthetic ledger unavailable")


class EventConflict(ValueError):
    def __init__(self):
        super().__init__("Event identifier already used with different input")


@dataclass(frozen=True)
class AdvisoryReceipt:
    result: dict
    idempotent_replay: bool


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class SyntheticLedger(ReplayGuard):
    """Single-host SQLite pilot; file must be in a trusted disposable directory."""

    def __init__(self, path):
        self.path = Path(path).resolve()
        # Never create or initialize a database through the open-existing API.
        with self._connection():
            pass

    @classmethod
    def create(cls, path, *, max_nonces=MAX_CAPACITY, max_events=MAX_CAPACITY):
        for capacity in (max_nonces, max_events):
            if type(capacity) is not int or not 1 <= capacity <= MAX_CAPACITY:
                raise LedgerUnavailable()
        path = Path(path).resolve()
        try:
            # Exclusive creation: existing files, including unrelated databases,
            # must not be replaced, migrated or initialized.
            with path.open("xb"):
                pass
            with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True,
                                         timeout=1.0)) as conn:
                conn.execute("PRAGMA synchronous=FULL")
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("CREATE TABLE pilot_meta (id INTEGER PRIMARY KEY CHECK(id=1), "
                             "high_water INTEGER NOT NULL, max_nonces INTEGER NOT NULL, "
                             "max_events INTEGER NOT NULL)")
                conn.execute("INSERT INTO pilot_meta VALUES (1,-1,?,?)", (max_nonces, max_events))
                conn.execute("CREATE TABLE nonce_claims (key_id TEXT NOT NULL, nonce TEXT NOT NULL, "
                             "valid_until INTEGER NOT NULL, PRIMARY KEY(key_id,nonce))")
                conn.execute("CREATE TABLE loss_events (tenant TEXT NOT NULL, event_id TEXT NOT NULL, "
                             "digest TEXT NOT NULL, result TEXT NOT NULL, PRIMARY KEY(tenant,event_id))")
                conn.execute(f"PRAGMA application_id={APPLICATION_ID}")
                conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
                conn.commit()
        except (OSError, sqlite3.Error):
            # Fail closed. A partially initialized newly created file may be
            # left for explicit operator inspection; no automatic removal.
            raise LedgerUnavailable() from None
        return cls(path)

    @staticmethod
    def _identity(conn):
        if (conn.execute("PRAGMA application_id").fetchone() != (APPLICATION_ID,)
                or conn.execute("PRAGMA user_version").fetchone() != (SCHEMA_VERSION,)):
            raise LedgerUnavailable()
        objects = conn.execute("SELECT type,name FROM sqlite_master "
                               "WHERE name NOT GLOB 'sqlite_*'").fetchall()
        if set(objects) != {("table", name) for name in TABLES}:
            raise LedgerUnavailable()
        info = conn.execute("SELECT id,high_water,max_nonces,max_events FROM pilot_meta").fetchall()
        if len(info) != 1:
            raise LedgerUnavailable()
        row_id, high_water, max_nonces, max_events = info[0]
        if (row_id != 1 or (high_water != -1 and not _epoch(high_water))
                or any(type(x) is not int or not 1 <= x <= MAX_CAPACITY
                       for x in (max_nonces, max_events))):
            raise LedgerUnavailable()
        return high_water, max_nonces, max_events

    @contextmanager
    def _connection(self, *, write=False):
        try:
            # Inspect an existing file read-only before opening a writable
            # connection. Use a trusted directory; the marker is not a MAC.
            if write:
                with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro",
                                             uri=True, timeout=1.0)) as inspection:
                    self._identity(inspection)
            mode = "rw" if write else "ro"
            with closing(sqlite3.connect(self.path.as_uri() + "?mode=" + mode, uri=True,
                                         timeout=1.0)) as conn:
                # Recheck identity inside the write transaction.
                self._identity(conn)
                if write:
                    conn.execute("PRAGMA synchronous=FULL")
                    conn.execute("BEGIN IMMEDIATE")
                    self._identity(conn)
                try:
                    yield conn
                    if write:
                        conn.commit()
                except BaseException:
                    if write:
                        conn.rollback()
                    raise
        except (OSError, sqlite3.Error):
            raise LedgerUnavailable() from None

    def claim(self, key_id, nonce, now, valid_until):
        if (not _match(KEY_ID, key_id) or not _match(EVENT_PATTERN, nonce)
                or not _epoch(now) or not _epoch(valid_until) or valid_until < now):
            raise AuthRejected()
        with self._connection(write=True) as conn:
            high_water, cap, _ = self._identity(conn)
            if now < high_water:
                raise AuthRejected()
            conn.execute("DELETE FROM nonce_claims WHERE valid_until < ?", (now,))
            if (conn.execute("SELECT 1 FROM nonce_claims WHERE key_id=? AND nonce=?",
                             (key_id, nonce)).fetchone()
                    or conn.execute("SELECT count(*) FROM nonce_claims").fetchone()[0] >= cap):
                raise AuthRejected()
            conn.execute("INSERT INTO nonce_claims VALUES (?,?,?)", (key_id, nonce, valid_until))
            conn.execute("UPDATE pilot_meta SET high_water=? WHERE id=1", (now,))

    def record(self, tenant, body):
        """Persist a deterministic advisory receipt, never the raw request or key."""
        if not _match(TENANT_ID, tenant):
            raise AuthRejected()
        data = decode_request(body)
        result = estimate_loss(data)
        digest = hashlib.sha256(_canonical(data).encode("ascii")).hexdigest()
        encoded = _canonical(result)
        with self._connection(write=True) as conn:
            _, _, cap = self._identity(conn)
            existing = conn.execute("SELECT digest,result FROM loss_events "
                                    "WHERE tenant=? AND event_id=?",
                                    (tenant, data["event_id"])).fetchone()
            if existing is not None:
                old_digest, old_result = existing
                if old_digest != digest:
                    raise EventConflict()
                if old_result != encoded:
                    raise LedgerUnavailable()
                return AdvisoryReceipt(result, True)
            if conn.execute("SELECT count(*) FROM loss_events").fetchone()[0] >= cap:
                # No eviction of retained event IDs; otherwise a retry might
                # be treated as a new event.
                raise LedgerUnavailable()
            conn.execute("INSERT INTO loss_events VALUES (?,?,?,?)",
                         (tenant, data["event_id"], digest, encoded))
            return AdvisoryReceipt(result, False)


class SyntheticLossConnector:
    """The only pilot consumer boundary: verify first, then record the event."""

    def __init__(self, credentials, ledger, *, clock=None):
        if type(ledger) is not SyntheticLedger:
            raise LedgerUnavailable()
        self._ledger = ledger
        self._verifier = SyntheticServiceVerifier(credentials, clock=clock, replay=ledger)

    def process(self, body, envelope, *, expected_tenant, method, path):
        tenant = self._verifier.authenticate(body, envelope, expected_tenant=expected_tenant,
                                             method=method, path=path)
        return self._ledger.record(tenant, body)


def main():
    import secrets
    import tempfile
    import time
    from uuid import uuid4
    from app.inna_service_auth import METHOD, PATH, SCOPE, SyntheticCredential, sign_fixture

    fixture = Path(__file__).resolve().parents[1] / "integrations/inna/example.synthetic.json"
    with fixture.open("rb") as stream:
        body = stream.read(8193)
    now = int(time.time())
    tenant = "synthetic-tenant-a"
    cred = SyntheticCredential("synthetic-demo", secrets.token_bytes(32),
                               tenant, SCOPE, now-1, now+300)
    with tempfile.TemporaryDirectory(prefix="qualityrpa-inna-ledger-") as tmp:
        db = Path(tmp) / "synthetic-ledger.sqlite"
        connector = SyntheticLossConnector([cred], SyntheticLedger.create(db), clock=lambda: now)
        signed = sign_fixture(body, cred, now, str(uuid4()))
        first = connector.process(body, signed, expected_tenant=tenant, method=METHOD, path=PATH)
        after_restart = SyntheticLossConnector([cred], SyntheticLedger(db), clock=lambda: now)
        try:
            after_restart.process(body, signed, expected_tenant=tenant, method=METHOD, path=PATH)
        except AuthRejected:
            print("PERSISTENT_REPLAY_REJECTION=PASS")
        else:
            raise RuntimeError("Persisted replay must be rejected")
        fresh = sign_fixture(body, cred, now, str(uuid4()))
        second = after_restart.process(body, fresh, expected_tenant=tenant, method=METHOD, path=PATH)
        if (first.idempotent_replay or not second.idempotent_replay
                or first.result != second.result or first.result["estimated_total_cost_cents"] != 27000
                or first.result["action_authorized"] is not False):
            raise RuntimeError("Unexpected synthetic receipt")
        print("EVENT_IDEMPOTENCY=PASS")
        print("SYNTHETIC_CONNECTOR=PASS")
    print("LEDGER_SCOPE=DISPOSABLE_SYNTHETIC_SQLITE")
    print("INNA_RUNTIME=NOT_CONNECTED")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    main()
