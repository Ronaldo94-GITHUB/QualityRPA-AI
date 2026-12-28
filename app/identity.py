"""IND22-A: isolated, synthetic local identity pilot. No business-data access."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time

APP_ID = 0x51525052
SCHEMA_VERSION = 1
ROLES = {
    "administrador": ("identidade.propria", "sessoes.proprias", "usuarios.listar", "auditoria.listar"),
    "gestor": ("identidade.propria", "sessoes.proprias"),
    "colaborador": ("identidade.propria", "sessoes.proprias"),
    "leitor": ("identidade.propria", "sessoes.proprias"),
}
ABSOLUTE_TTL = 8 * 60 * 60
IDLE_TTL = 15 * 60
CODE_COUNT = 8
MAX_USERS = 200
MAX_SESSIONS = 5
MAX_AUDIT = 50000
AUDIT_TTL = 30 * 86400
LOGIN_WINDOW = 600
LOGIN_LIMIT = 5
GLOBAL_WINDOW = 60
GLOBAL_LIMIT = 20
CODE_RE = re.compile(r"^[a-f0-9]{32}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
DEMO_RE = re.compile(r"^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$")
TABLES = {"identities", "login_codes", "sessions", "attempts", "identity_audit"}
_HASH_SLOTS = threading.BoundedSemaphore(2)


class IdentityError(Exception):
    pass


class Denied(IdentityError):
    pass


class Forbidden(IdentityError):
    pass


class Limited(IdentityError):
    pass


class Unavailable(IdentityError):
    pass


def configured_path(environ=None):
    env = os.environ if environ is None else environ
    raw = env.get("QUALITYRPA_IDENTITY_PATH", "")
    if not raw:
        raise Unavailable()
    try:
        target = Path(raw).resolve()
        for variable, other in env.items():
            if (variable.startswith("QUALITYRPA_") and variable.endswith("_PATH")
                    and variable != "QUALITYRPA_IDENTITY_PATH" and other):
                candidate = Path(other).resolve()
                if target == candidate or (target.exists() and candidate.exists() and target.samefile(candidate)):
                    raise Unavailable()
        return target
    except (OSError, ValueError, RuntimeError) as exc:
        raise Unavailable() from exc


def _validate_demo(value):
    if not isinstance(value, str) or not DEMO_RE.fullmatch(value):
        raise ValueError("Synthetic identifier required")


def validate_password(password):
    # No trimming, silent truncation, composition rules or stored plaintext.
    if not isinstance(password, str) or not 15 <= len(password) <= 128:
        raise ValueError("Password must contain 15 to 128 characters")
    raw = password.encode("utf-8")
    if len(raw) > 512 or "\x00" in password or len(set(password)) < 6:
        raise ValueError("Choose a stronger unique passphrase")
    return raw


def _derive(password, salt):
    if not _HASH_SLOTS.acquire(blocking=False):
        raise Limited()
    try:
        return hashlib.scrypt(password, salt=salt, n=2**15, r=8, p=3,
                              maxmem=64 * 1024 * 1024, dklen=32)
    finally:
        _HASH_SLOTS.release()


def _digest(value):
    return hashlib.sha256(value.encode("ascii")).digest()


def _code_set():
    return [secrets.token_hex(16) for _ in range(CODE_COUNT)]


@dataclass(frozen=True)
class Principal:
    tenant: str
    user: str
    role: str
    permissions: tuple

    def public(self):
        return {"empresa_demo": self.tenant, "usuario_demo": self.user,
                "perfil": self.role, "permissoes": list(self.permissions),
                "modo": "piloto_local_sintetico", "acesso_dados_operacionais": False,
                "producao_autorizada": False}


def initialize(path):
    """Explicit operator action only; never overwrite or adopt another file."""
    _initialize(path)


def _initialize(path, schema_version=SCHEMA_VERSION, configure=None):
    path = Path(path)
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(descriptor)
    try:
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute(f"PRAGMA user_version={schema_version}")
            db.executescript("""
                CREATE TABLE identities (
                    tenant TEXT NOT NULL, username TEXT NOT NULL, role TEXT NOT NULL,
                    salt BLOB NOT NULL, password_hash BLOB NOT NULL,
                    generation INTEGER NOT NULL DEFAULT 1, active INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY (tenant, username)
                );
                CREATE TABLE login_codes (
                    tenant TEXT NOT NULL, username TEXT NOT NULL, digest BLOB NOT NULL,
                    PRIMARY KEY (tenant, username, digest),
                    FOREIGN KEY (tenant, username) REFERENCES identities(tenant, username)
                );
                CREATE TABLE sessions (
                    digest BLOB PRIMARY KEY, tenant TEXT NOT NULL, username TEXT NOT NULL,
                    generation INTEGER NOT NULL, created INTEGER NOT NULL, seen INTEGER NOT NULL,
                    expires INTEGER NOT NULL,
                    FOREIGN KEY (tenant, username) REFERENCES identities(tenant, username)
                );
                CREATE INDEX sessions_owner ON sessions(tenant, username);
                CREATE TABLE attempts (
                    bucket TEXT PRIMARY KEY, expires INTEGER NOT NULL, count INTEGER NOT NULL
                );
                CREATE TABLE identity_audit (
                    id INTEGER PRIMARY KEY, at INTEGER NOT NULL, tenant TEXT,
                    username TEXT, event TEXT NOT NULL
                );
                CREATE INDEX identity_audit_owner ON identity_audit(tenant,id);
            """)
            if configure:
                configure(db)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


class IdentityStore:
    schema_version = SCHEMA_VERSION
    tables = TABLES
    login_pattern = CODE_RE
    roles = ROLES

    def __init__(self, path, clock=time.time):
        self.path = Path(path).resolve()
        self.clock = clock

    @contextmanager
    def _transaction(self):
        # No implicit creation or migration, even when an API receives a request.
        try:
            with closing(sqlite3.connect(self.path.as_uri()+"?mode=rw", uri=True, timeout=3)) as db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                if (db.execute("PRAGMA application_id").fetchone()[0] != APP_ID
                    or db.execute("PRAGMA user_version").fetchone()[0] != self.schema_version
                    or {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")} != self.tables):
                    raise Unavailable()
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    yield db
        except (sqlite3.Error, OSError) as exc:
            raise Unavailable() from exc

    def _now(self):
        return int(self.clock())

    def _audit(self, db, now, tenant, user, event):
        # Bounded retention; no passwords, codes, tokens, text input or IP addresses.
        db.execute("DELETE FROM identity_audit WHERE at<?", (now-AUDIT_TTL,))
        if db.execute("SELECT COUNT(*) FROM identity_audit").fetchone()[0] >= MAX_AUDIT:
            raise Unavailable()
        db.execute("INSERT INTO identity_audit(at,tenant,username,event) VALUES(?,?,?,?)",
                   (now, tenant, user, event))

    def provision(self, tenant, user, role, password):
        """Offline synthetic provisioning; no public registration or superuser bypass."""
        _validate_demo(tenant)
        _validate_demo(user)
        if role not in self.roles:
            raise ValueError("Invalid role")
        raw = validate_password(password)
        salt = secrets.token_bytes(16)
        password_hash = _derive(raw, salt)
        codes = _code_set()
        with self._transaction() as db:
            if db.execute("SELECT COUNT(*) FROM identities").fetchone()[0] >= MAX_USERS:
                raise Limited()
            if db.execute("SELECT 1 FROM identities WHERE tenant=? AND username=?", (tenant,user)).fetchone():
                raise Forbidden()
            db.execute("INSERT INTO identities(tenant,username,role,salt,password_hash) VALUES(?,?,?,?,?)",
                       (tenant,user,role,salt,password_hash))
            self._insert_codes(db, tenant, user, codes)
            self._audit(db,self._now(),tenant,user,"provisioned")
        return codes

    @staticmethod
    def _insert_codes(db, tenant, user, codes):
        db.executemany("INSERT INTO login_codes VALUES(?,?,?)",
                       [(tenant,user,_digest(code)) for code in codes])

    def reset(self, tenant, user, password):
        """Offline credential rotation; invalidates every earlier code and session."""
        _validate_demo(tenant)
        _validate_demo(user)
        salt = secrets.token_bytes(16)
        password_hash = _derive(validate_password(password),salt)
        codes = _code_set()
        with self._transaction() as db:
            if db.execute("UPDATE identities SET salt=?,password_hash=?,generation=generation+1 WHERE tenant=? AND username=? AND active=1",
                          (salt,password_hash,tenant,user)).rowcount != 1:
                raise Denied()
            db.execute("DELETE FROM login_codes WHERE tenant=? AND username=?", (tenant,user))
            db.execute("DELETE FROM sessions WHERE tenant=? AND username=?", (tenant,user))
            self._insert_codes(db,tenant,user,codes)
            db.execute("DELETE FROM attempts WHERE bucket=?", ("account:"+tenant+":"+user,))
            self._audit(db,self._now(),tenant,user,"credentials_rotated")
        return codes

    def disable(self, tenant, user):
        _validate_demo(tenant)
        _validate_demo(user)
        with self._transaction() as db:
            if db.execute("UPDATE identities SET active=0,generation=generation+1 WHERE tenant=? AND username=? AND active=1",
                          (tenant,user)).rowcount != 1:
                raise Denied()
            db.execute("DELETE FROM sessions WHERE tenant=? AND username=?", (tenant,user))
            db.execute("DELETE FROM login_codes WHERE tenant=? AND username=?", (tenant,user))
            self._audit(db,self._now(),tenant,user,"account_disabled")

    @staticmethod
    def _take_bucket(db,bucket,now,window,limit):
        row=db.execute("SELECT count FROM attempts WHERE bucket=?", (bucket,)).fetchone()
        if row and row["count"] >= limit:
            return False
        db.execute("""INSERT INTO attempts(bucket,expires,count) VALUES(?,?,1)
                      ON CONFLICT(bucket) DO UPDATE SET count=count+1""", (bucket,now+window))
        return True

    def _reserve_login(self,tenant,user,now):
        # Reserve quota before expensive password work. Unknown accounts share a
        # bounded bucket, with the same response and KDF as incorrect passwords.
        with self._transaction() as db:
            db.execute("DELETE FROM attempts WHERE expires<=?", (now,))
            row=db.execute("SELECT * FROM identities WHERE tenant=? AND username=?", (tenant,user)).fetchone()
            bucket="account:"+tenant+":"+user if row else "unknown"
            global_ok=self._take_bucket(db,"global",now,GLOBAL_WINDOW,GLOBAL_LIMIT)
            account_ok=global_ok and self._take_bucket(db,bucket,now,LOGIN_WINDOW,LOGIN_LIMIT)
        if not account_ok:
            raise Limited()
        return row

    def login(self,tenant,user,password,code):
        _validate_demo(tenant)
        _validate_demo(user)
        raw=password.encode("utf-8")
        if not 1 <= len(raw) <= 512 or not self.login_pattern.fullmatch(code):
            raise Denied()
        now=self._now()
        row=self._reserve_login(tenant,user,now)
        salt=row["salt"] if row else bytes(16)
        expected=row["password_hash"] if row else bytes(32)
        valid=hmac.compare_digest(_derive(raw,salt),expected)
        token=None
        with self._transaction() as db:
            current=db.execute("SELECT * FROM identities WHERE tenant=? AND username=?", (tenant,user)).fetchone()
            if (valid and row and current and current["active"] == 1
                and current["generation"] == row["generation"] and current["role"] in self.roles):
                # Factor consumption and session issuance share a transaction.
                if self._consume_login_factor(db,current,code,self._now()):
                    now=self._now()
                    db.execute("DELETE FROM sessions WHERE expires<=? OR seen<=?", (now,now-IDLE_TTL))
                    db.execute("""DELETE FROM sessions WHERE digest IN (
                            SELECT digest FROM sessions WHERE tenant=? AND username=?
                            ORDER BY created DESC, digest DESC LIMIT -1 OFFSET ?)""", (tenant,user,MAX_SESSIONS-1))
                    token=secrets.token_urlsafe(32)
                    db.execute("INSERT INTO sessions VALUES(?,?,?,?,?,?,?)",
                               (_digest(token),tenant,user,current["generation"],now,now,now+ABSOLUTE_TTL))
                    self._audit(db,now,tenant,user,"login_succeeded")
            if not token:
                self._audit(db,self._now(),tenant if current else None,user if current else None,"login_denied")
        if not token:
            raise Denied()
        return token

    @staticmethod
    def _consume_login_factor(db, row, code, now):
        return db.execute("DELETE FROM login_codes WHERE tenant=? AND username=? AND digest=?",
                          (row["tenant"],row["username"],_digest(code))).rowcount == 1

    def _principal(self,db,token,now,permission):
        if not isinstance(token,str) or not TOKEN_RE.fullmatch(token):
            raise Denied()
        row=db.execute("""SELECT s.*,i.role,i.active,i.generation AS current_generation
            FROM sessions s JOIN identities i ON i.tenant=s.tenant AND i.username=s.username
            WHERE s.digest=?""", (_digest(token),)).fetchone()
        if (not row or row["active"] != 1 or row["generation"] != row["current_generation"]
                or not row["created"] <= row["seen"] <= now < row["expires"]
                or now-row["seen"] >= IDLE_TTL or row["role"] not in self.roles):
            raise Denied()
        if permission not in self.roles[row["role"]]:
            raise Forbidden()
        db.execute("UPDATE sessions SET seen=? WHERE digest=?", (now,_digest(token)))
        return Principal(row["tenant"], row["username"], row["role"], self.roles[row["role"]])

    def whoami(self,token):
        with self._transaction() as db:
            return self._principal(db,token,self._now(),"identidade.propria").public()

    def list_users(self,token):
        with self._transaction() as db:
            principal=self._principal(db,token,self._now(),"usuarios.listar")
            return [{"usuario_demo":r["username"],"perfil":r["role"],"ativo":bool(r["active"])}
                    for r in db.execute("SELECT username,role,active FROM identities WHERE tenant=? ORDER BY username",
                                        (principal.tenant,))]

    def list_audit(self,token):
        with self._transaction() as db:
            principal=self._principal(db,token,self._now(),"auditoria.listar")
            return [{"momento_unix":r["at"],"usuario_demo":r["username"],"evento":r["event"]}
                    for r in db.execute("SELECT at,username,event FROM identity_audit WHERE tenant=? AND at>=? ORDER BY id DESC LIMIT 100",
                                        (principal.tenant,self._now()-AUDIT_TTL))]

    def revoke(self,token,all_sessions=False):
        with self._transaction() as db:
            now=self._now()
            principal=self._principal(db,token,now,"sessoes.proprias")
            if all_sessions:
                db.execute("DELETE FROM sessions WHERE tenant=? AND username=?", (principal.tenant,principal.user))
            else:
                db.execute("DELETE FROM sessions WHERE digest=?", (_digest(token),))
            self._audit(db,now,principal.tenant,principal.user,"sessions_revoked" if all_sessions else "logout")
