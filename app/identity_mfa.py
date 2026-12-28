"""IND22-B: local TOTP enrolment and offline recovery; no operational access."""
import base64
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import stat
import struct

from app.identity import (IdentityStore, TABLES, ROLES, MAX_USERS, CODE_RE,
    Denied, Forbidden, Limited, Unavailable, _initialize, _validate_demo,
    _derive, _digest, _code_set, validate_password, configured_path)

MFA_SCHEMA = 2
MFA_TABLES = TABLES | {"mfa_factors", "mfa_config"}
TOTP_RE = re.compile(r"^[0-9]{6}$")
STEP = 30
MASTER_BYTES = 32


def _master_ok(value):
    if type(value) is not bytes or len(value) != MASTER_BYTES:
        raise Unavailable()
    return value


def _key_id(master):
    return hmac.digest(_master_ok(master), b"QualityRPA/MFA/v1/store-key-id", "sha256")


def _private_key_path(env=None):
    env = os.environ if env is None else env
    raw = env.get("QUALITYRPA_MFA_KEY_FILE", "")
    if not raw:
        raise Unavailable()
    try:
        path = Path(raw)
        if not path.is_absolute() or path.is_symlink():
            raise Unavailable()
        path = path.resolve()
        root = Path(__file__).resolve().parents[1]
        if path.is_relative_to(root):
            raise Unavailable()
        for name, value in env.items():
            if name.startswith("QUALITYRPA_") and name.endswith("_PATH") and value:
                other = Path(value).resolve()
                if path == other or (path.exists() and other.exists() and path.samefile(other)):
                    raise Unavailable()
        return path
    except (OSError, ValueError, RuntimeError) as exc:
        raise Unavailable() from exc


def create_master_file(env=None):
    path = _private_key_path(env)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(secrets.token_bytes(MASTER_BYTES))
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def load_master(env=None):
    path = _private_key_path(env)
    try:
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        # Nonblocking open also prevents hanging on a POSIX FIFO.
        flags |= getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_size != MASTER_BYTES
                    or (os.name != "nt" and info.st_mode & 0o077)):
                raise Unavailable()
            return _master_ok(stream.read(MASTER_BYTES+1))
    except OSError as exc:
        raise Unavailable() from exc


def totp_at(seed, counter, digits=6):
    """RFC 6238 with HMAC-SHA1 (authenticator interoperability)."""
    if not 0 <= counter < 2**64 or digits not in (6, 8):
        raise ValueError("Invalid TOTP parameters")
    digest = hmac.digest(seed, struct.pack(">Q", counter), "sha1")
    offset = digest[-1] & 15
    number = struct.unpack(">I", digest[offset:offset+4])[0] & 0x7fffffff
    return str(number % (10**digits)).zfill(digits)


def _seed(master, row):
    # Domain-separated PRF, unique per random account salt and synthetic identity.
    # The database stores neither seed nor master. A master compromise impacts
    # every account in this pilot, so it is a separate local protected file.
    context = (row["tenant"] + ":" + row["username"] + ":").encode("ascii")
    return hmac.digest(master, b"QualityRPA/MFA/v1/seed\0" + context + row["salt"], "sha256")[:20]


def _match(seed, code, now, last):
    if not isinstance(code, str) or not TOTP_RE.fullmatch(code) or not 0 <= now // STEP < 2**64-1:
        return None
    current = now // STEP
    matches = [i for i in (current-1,current,current+1)
               if i >= 0 and hmac.compare_digest(totp_at(seed,i),code)]
    # Never accept a consumed or older step, even after restart/clock rollback.
    return max(matches) if matches and min(matches) > last else None


@dataclass(frozen=True)
class Enrolment:
    manual_seed: str = field(repr=False)
    recovery_codes: tuple = field(repr=False)


def _configure_mfa(db, master):
    db.execute("""CREATE TABLE mfa_factors (
        tenant TEXT NOT NULL, username TEXT NOT NULL, confirmed INTEGER NOT NULL DEFAULT 0,
        last_step INTEGER NOT NULL DEFAULT -1, PRIMARY KEY (tenant,username),
        FOREIGN KEY (tenant,username) REFERENCES identities(tenant,username))""")
    db.execute("CREATE TABLE mfa_config (id INTEGER PRIMARY KEY CHECK(id=1), key_id BLOB NOT NULL)")
    db.execute("INSERT INTO mfa_config VALUES(1,?)", (_key_id(master),))


def initialize_mfa(path, master):
    _master_ok(master)
    _initialize(path, MFA_SCHEMA, lambda db: _configure_mfa(db,master))


class MFAStore(IdentityStore):
    schema_version = MFA_SCHEMA
    tables = MFA_TABLES
    login_pattern = TOTP_RE

    def __init__(self, path, master, **kwargs):
        super().__init__(path, **kwargs)
        self._master = _master_ok(master)

    @contextmanager
    def _transaction(self):
        with super()._transaction() as db:
            row = db.execute("SELECT key_id FROM mfa_config WHERE id=1").fetchone()
            if not row or not hmac.compare_digest(row["key_id"],_key_id(self._master)):
                raise Unavailable()
            yield db

    def _enrolment(self, row, codes):
        return Enrolment(base64.b32encode(_seed(self._master,row)).decode("ascii"),tuple(codes))

    def provision(self, tenant, user, role, password):
        return self._provision(tenant,user,role,password)

    def _assert_active_tenant(self, db, tenant):
        # Earlier synthetic pilots have no explicit tenant registry.
        pass

    def _provision(self, tenant, user, role, password, configure=None):
        _validate_demo(tenant)
        _validate_demo(user)
        if role not in self.roles:
            raise ValueError("Invalid role")
        salt = secrets.token_bytes(16)
        hashed = _derive(validate_password(password),salt)
        codes = _code_set()
        with self._transaction() as db:
            self._assert_active_tenant(db, tenant)
            if db.execute("SELECT COUNT(*) FROM identities").fetchone()[0] >= MAX_USERS:
                raise Limited()
            if db.execute("SELECT 1 FROM identities WHERE tenant=? AND username=?",(tenant,user)).fetchone():
                raise Forbidden()
            db.execute("INSERT INTO identities(tenant,username,role,salt,password_hash) VALUES(?,?,?,?,?)",
                       (tenant,user,role,salt,hashed))
            db.execute("INSERT INTO mfa_factors(tenant,username) VALUES(?,?)",(tenant,user))
            self._insert_codes(db,tenant,user,codes)
            if configure is not None:
                configure(db)
            self._audit(db,self._now(),tenant,user,"mfa_provisioned")
            row = db.execute("SELECT * FROM identities WHERE tenant=? AND username=?",(tenant,user)).fetchone()
        return self._enrolment(row,codes)

    def _password_check(self, tenant, user, password):
        _validate_demo(tenant)
        _validate_demo(user)
        raw = password.encode("utf-8")
        if not 1 <= len(raw) <= 512:
            raise Denied()
        row = self._reserve_login(tenant,user,self._now())
        actual = _derive(raw,row["salt"] if row else bytes(16))
        valid = hmac.compare_digest(actual,row["password_hash"] if row else bytes(32))
        return row,valid

    @staticmethod
    def _current(db,tenant,user,snapshot,valid):
        row = db.execute("SELECT * FROM identities WHERE tenant=? AND username=?",(tenant,user)).fetchone()
        if (not valid or not snapshot or not row or row["active"] != 1
                or row["generation"] != snapshot["generation"]):
            return None
        return row

    def activate(self,tenant,user,password,code):
        if not isinstance(code,str) or not TOTP_RE.fullmatch(code):
            raise Denied()
        snapshot,valid = self._password_check(tenant,user,password)
        ok = False
        with self._transaction() as db:
            row = self._current(db,tenant,user,snapshot,valid)
            if row:
                factor = db.execute("SELECT * FROM mfa_factors WHERE tenant=? AND username=?",(tenant,user)).fetchone()
                step = _match(_seed(self._master,row),code,self._now(),factor["last_step"]) if factor else None
                if step is not None and factor["confirmed"] == 0:
                    db.execute("UPDATE mfa_factors SET confirmed=1,last_step=? WHERE tenant=? AND username=?",
                               (step,tenant,user))
                    self._audit(db,self._now(),tenant,user,"mfa_activated")
                    ok = True
            if not ok:
                self._audit(db,self._now(),tenant if snapshot else None,user if snapshot else None,"mfa_activation_denied")
        if not ok:
            raise Denied()

    def _consume_login_factor(self, db, row, code, now):
        tenant,user = row["tenant"],row["username"]
        factor = db.execute("SELECT * FROM mfa_factors WHERE tenant=? AND username=?",(tenant,user)).fetchone()
        if not factor or factor["confirmed"] != 1:
            return False
        step = _match(_seed(self._master,row),code,now,factor["last_step"])
        if step is None:
            return False
        return db.execute("UPDATE mfa_factors SET last_step=? WHERE tenant=? AND username=? AND last_step<?",
                          (step,tenant,user,step)).rowcount == 1

    def recover(self, tenant, user, password, recovery_code):
        """Offline only: password + saved one-time recovery code; no session."""
        if not isinstance(recovery_code,str) or not CODE_RE.fullmatch(recovery_code):
            raise Denied()
        snapshot,valid = self._password_check(tenant,user,password)
        # Re-key the seed, rotate all recovery codes, and revoke every session.
        # Password remains the same, but receives a fresh scrypt salt.
        salt = secrets.token_bytes(16)
        hashed = _derive(password.encode("utf-8"),salt) if valid else None
        codes = _code_set()
        result = None
        with self._transaction() as db:
            row = self._current(db,tenant,user,snapshot,valid)
            if row and db.execute("DELETE FROM login_codes WHERE tenant=? AND username=? AND digest=?",
                                  (tenant,user,_digest(recovery_code))).rowcount == 1:
                db.execute("UPDATE identities SET salt=?,password_hash=?,generation=generation+1 WHERE tenant=? AND username=?",
                           (salt,hashed,tenant,user))
                db.execute("DELETE FROM sessions WHERE tenant=? AND username=?",(tenant,user))
                db.execute("DELETE FROM login_codes WHERE tenant=? AND username=?",(tenant,user))
                if db.execute("UPDATE mfa_factors SET confirmed=0,last_step=-1 WHERE tenant=? AND username=?",
                              (tenant,user)).rowcount != 1:
                    raise Unavailable()
                self._insert_codes(db,tenant,user,codes)
                self._audit(db,self._now(),tenant,user,"mfa_recovery_rotated")
                updated = db.execute("SELECT * FROM identities WHERE tenant=? AND username=?",(tenant,user)).fetchone()
                result = self._enrolment(updated,codes)
            if result is None:
                self._audit(db,self._now(),tenant if snapshot else None,user if snapshot else None,"mfa_recovery_denied")
        if result is None:
            raise Denied()
        return result

    def reset(self,*args,**kwargs):
        # No password-only administrative bypass in the MFA pilot.
        raise Forbidden()

    def whoami(self,token):
        return {**super().whoami(token),"mfa":"totp","mfa_verified":True}


def configured_mfa_store():
    return MFAStore(configured_path(),load_master())
