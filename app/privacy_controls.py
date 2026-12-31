"""IND29-A: local synthetic privacy lifecycle, not a legal compliance claim."""
import hmac
import secrets
from types import MappingProxyType

from app.ai_secure_boundary import SecureBoundaryStore, _guard_event
from app.audit_integrity import Checkpoint
from app.identity import AUDIT_TTL, Denied, Forbidden, Unavailable, _initialize, _validate_demo
from app.identity_mfa import TOTP_RE
from app.identity_audit_chain import SIMPLE, _check_key, _configure_audited, _sign

SCHEMA = 9
DOMAIN = b"QualityRPA/IND29-A/privacy/v1"
TABLES = SecureBoundaryStore.tables | {"privacy_preferences"}
PURPOSE = "preferencias_opcionais"
VERSION = "1"
TTL = 30 * 86400
LOCALES = frozenset({"pt-BR", "en-US"})
LAYOUTS = frozenset({"padrao", "compacto"})
EVENTS = frozenset({
    "privacy_consent_granted", "privacy_consent_withdrawn",
    "privacy_preferences_saved", "privacy_preferences_deleted",
    "privacy_preferences_expired", "privacy_exported", "privacy_account_closed",
    "privacy_closure_denied",
})
# Identity administrators see only explicitly classified, payload-free events.
# Subclass operational event families remain private by default.
IDENTITY_AUDIT_EVENTS = SIMPLE | EVENTS

def _audit_export_category(event):
    if event in IDENTITY_AUDIT_EVENTS:
        return event
    if event.startswith("rbac:"):
        # Existing authenticated RBAC event grammar has a bounded category
        # and optional record-ID suffix; preserve the category only.
        return ":".join(event.split(":")[:4])
    if event.startswith("q32:"):
        return "quality_review_activity"
    return "operational_activity"

NOTICE = MappingProxyType({
    "finalidade": PURPOSE, "versao": VERSION,
    "campos": ("idioma", "layout"), "retencao_dias": 30,
    "opcional": True, "dados_reais_permitidos": False,
})


def _privacy_event(tenant, user, event, at):
    if isinstance(event, str) and event in EVENTS:
        try:
            _validate_demo(tenant)
            _validate_demo(user)
        except ValueError:
            raise Unavailable() from None
        if type(at) is not int or at < 0:
            raise Unavailable()
        return
    _guard_event(tenant, user, event, at)


def _configure_privacy(db, mfa, active, instance):
    _configure_audited(db, mfa, active, instance)
    db.execute("""CREATE TABLE privacy_preferences (
        tenant TEXT NOT NULL, username TEXT NOT NULL,
        locale TEXT NOT NULL CHECK(locale IN ('pt-BR','en-US')),
        layout TEXT NOT NULL CHECK(layout IN ('padrao','compacto')),
        updated INTEGER NOT NULL, expires INTEGER NOT NULL,
        saved_event INTEGER NOT NULL REFERENCES identity_audit(id),
        tag TEXT NOT NULL, PRIMARY KEY (tenant,username),
        FOREIGN KEY (tenant,username) REFERENCES identities(tenant,username))""")


def initialize_privacy(path, mfa, ring, active, audit_key):
    """New disposable schema, no adoption/migration of any operational data."""
    _check_key(mfa, ring, audit_key)
    ring.get(active)
    instance = secrets.token_hex(16)
    _initialize(path, SCHEMA, lambda db: _configure_privacy(db, mfa, active, instance))
    return Checkpoint(instance, 0, _sign(audit_key, b"genesis", [instance], domain=DOMAIN))


class PrivacyStore(SecureBoundaryStore):
    """Self-service synthetic preferences; no caller-supplied owner or tenant."""
    schema_version = SCHEMA
    tables = TABLES
    audit_domain = DOMAIN
    _validate_audit_event = staticmethod(_privacy_event)

    @staticmethod
    def _state(db):
        consent, saved = {}, {}
        events = tuple(EVENTS) + ("account_disabled", "tenant_retired_sessions_revoked")
        placeholders = ",".join("?" for _ in events)
        for row in db.execute(f"""SELECT id,at,tenant,username,event FROM identity_audit
                WHERE event IN ({placeholders}) ORDER BY id""", events):
            seq, at, tenant, user, event = tuple(row)
            owner = (tenant, user)
            if event == "tenant_retired_sessions_revoked":
                for key in [key for key in consent.keys() | saved.keys() if key[0] == tenant]:
                    consent[key] = False
                    saved.pop(key, None)
            elif event == "privacy_consent_granted":
                consent[owner] = True
            elif event in ("privacy_consent_withdrawn", "privacy_account_closed", "account_disabled"):
                consent[owner] = False
                saved.pop(owner, None)
            elif event == "privacy_preferences_saved":
                if not consent.get(owner, False):
                    raise Unavailable()
                saved[owner] = (seq, at)
            elif event in ("privacy_preferences_deleted", "privacy_preferences_expired"):
                saved.pop(owner, None)
        return consent, saved

    def _tag(self, instance, tenant, user, locale, layout, updated, expires, seq):
        return _sign(self._audit_key, b"preferences",
                     [instance, tenant, user, locale, layout, updated, expires, seq], domain=DOMAIN)

    def _verify(self, db, instance):
        current = super()._verify(db, instance)
        consent, saved = self._state(db)
        found = set()
        for row in db.execute("""SELECT tenant,username,locale,layout,updated,expires,saved_event,tag
                FROM privacy_preferences"""):
            tenant, user, locale, layout, updated, expires, seq, tag = tuple(row)
            owner = (tenant, user)
            if (not consent.get(owner, False) or saved.get(owner) != (seq, updated)
                    or locale not in LOCALES or layout not in LAYOUTS
                    or type(updated) is not int or type(expires) is not int
                    or expires != updated + TTL or not isinstance(tag, str)):
                raise Unavailable()
            expected = self._tag(instance, tenant, user, locale, layout, updated, expires, seq)
            if not tag.isascii() or not hmac.compare_digest(tag, expected):
                raise Unavailable()
            found.add(owner)
        if found != set(saved):
            raise Unavailable()
        return current

    @staticmethod
    def _delete(db, tenant, user=None):
        # SQLite logical deletion with overwrite of deleted content where supported;
        # not a promise of physical erasure from storage snapshots or backups.
        db.execute("PRAGMA secure_delete=ON")
        if user is None:
            return db.execute("DELETE FROM privacy_preferences WHERE tenant=?", (tenant,)).rowcount
        return db.execute("DELETE FROM privacy_preferences WHERE tenant=? AND username=?",
                          (tenant, user)).rowcount

    def _audit(self, db, now, tenant, user, event):
        # Prior lifecycle operations must not leave optional preferences behind.
        if event == "account_disabled":
            self._delete(db, tenant, user)
        elif event == "tenant_retired_sessions_revoked":
            self._delete(db, tenant)
        super()._audit(db, now, tenant, user, event)

    def _principal_now(self, db, token):
        now = self._now()
        self._clock_guard(db, now)
        return now, self._principal(db, token, now, "identidade.propria")

    def _expire_owner(self, db, now, p):
        row = db.execute("SELECT expires FROM privacy_preferences WHERE tenant=? AND username=?",
                         (p.tenant, p.user)).fetchone()
        if row is not None and row[0] <= now:
            self._delete(db, p.tenant, p.user)
            self._audit(db, now, p.tenant, p.user, "privacy_preferences_expired")

    def consent_notice(self, token):
        with self._transaction() as db:
            _, p = self._principal_now(db, token)
            consent, _ = self._state(db)
            return {**NOTICE, "campos": list(NOTICE["campos"]),
                    "consentido": consent.get((p.tenant, p.user), False)}

    def set_consent(self, token, version, enabled):
        """Explicit opt-in only, withdrawal deletes optional preferences."""
        if type(version) is not str or version != VERSION or type(enabled) is not bool:
            raise Forbidden()
        with self._transaction() as db:
            now, p = self._principal_now(db, token)
            if not enabled:
                self._delete(db, p.tenant, p.user)
            self._audit(db, now, p.tenant, p.user,
                        "privacy_consent_granted" if enabled else "privacy_consent_withdrawn")
            return {"finalidade": PURPOSE, "versao": VERSION, "consentido": enabled}

    def save_preferences(self, token, locale, layout):
        if type(locale) is not str or locale not in LOCALES or type(layout) is not str or layout not in LAYOUTS:
            raise Forbidden()
        with self._transaction() as db:
            now, p = self._principal_now(db, token)
            consent, _ = self._state(db)
            if not consent.get((p.tenant, p.user), False):
                raise Forbidden()
            self._expire_owner(db, now, p)
            self._audit(db, now, p.tenant, p.user, "privacy_preferences_saved")
            pending = self._pending
            expires = now + TTL
            tag = self._tag(pending.instance, p.tenant, p.user, locale, layout, now, expires, pending.count)
            db.execute("""INSERT INTO privacy_preferences VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(tenant,username) DO UPDATE SET locale=excluded.locale,
                layout=excluded.layout,updated=excluded.updated,expires=excluded.expires,
                saved_event=excluded.saved_event,tag=excluded.tag""",
                (p.tenant, p.user, locale, layout, now, expires, pending.count, tag))
            return {"idioma": locale, "layout": layout, "expira_unix": expires}

    @staticmethod
    def _preferences(db, p):
        row = db.execute("SELECT locale,layout,expires FROM privacy_preferences WHERE tenant=? AND username=?",
                         (p.tenant, p.user)).fetchone()
        return None if row is None else {"idioma": row[0], "layout": row[1], "expira_unix": row[2]}

    def read_preferences(self, token):
        with self._transaction() as db:
            now, p = self._principal_now(db, token)
            self._expire_owner(db, now, p)
            return self._preferences(db, p)

    def delete_preferences(self, token):
        with self._transaction() as db:
            now, p = self._principal_now(db, token)
            removed = self._delete(db, p.tenant, p.user)
            self._audit(db, now, p.tenant, p.user, "privacy_preferences_deleted")
            return {"excluidos": removed, "escopo": PURPOSE}

    def purge_expired(self):
        """Trusted offline operator operation; only aggregate count returned."""
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            rows = db.execute("SELECT tenant,username FROM privacy_preferences WHERE expires<=? ORDER BY tenant,username",
                              (now,)).fetchall()
            for tenant, user in rows:
                self._delete(db, tenant, user)
                self._audit(db, now, tenant, user, "privacy_preferences_expired")
            return {"excluidos": len(rows)}

    def list_audit(self, token):
        """Tenant identity events only; operational events require their own view."""
        events = tuple(sorted(IDENTITY_AUDIT_EVENTS))
        placeholders = ",".join("?" for _ in events)
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            p = self._principal(db, token, now, "auditoria.listar")
            rows = db.execute(
                "SELECT at,username,event FROM identity_audit WHERE tenant=? AND at>=? "
                "AND event IN (" + placeholders + ") ORDER BY id DESC LIMIT 100",
                (p.tenant, now-AUDIT_TTL, *events))
            return [{"momento_unix": r["at"], "usuario_demo": r["username"],
                     "evento": r["event"]} for r in rows]

    def export_my_data(self, token):
        """Bounded JSON-compatible export of explicitly selected own data."""
        with self._transaction() as db:
            now, p = self._principal_now(db, token)
            self._expire_owner(db, now, p)
            consent, _ = self._state(db)
            grants = [row[0] for row in db.execute(
                "SELECT module FROM module_grants WHERE tenant=? AND username=? ORDER BY module",
                (p.tenant, p.user))]
            records = [{"id": r[0], "modulo": r[1], "estado": r[2], "criado_unix": r[3], "alterado_unix": r[4]}
                       for r in db.execute("""SELECT record_id,module,state,created,updated FROM synthetic_records
                       WHERE tenant=? AND owner=? ORDER BY record_id""", (p.tenant, p.user))]
            # No credential, session digest, third-party reviewer, raw payload or
            # audit record ID; group by category without record-specific suffix.
            counts = {}
            for row in db.execute("SELECT event FROM identity_audit WHERE tenant=? AND username=?", (p.tenant, p.user)):
                event = row[0]
                category = _audit_export_category(event)
                counts[category] = counts.get(category, 0) + 1
            self._audit(db, now, p.tenant, p.user, "privacy_exported")
            return {"modo": "piloto_local_sintetico", "gerado_unix": now,
                    "identidade": {"empresa_demo": p.tenant, "usuario_demo": p.user, "perfil": p.role},
                    "modulos": grants, "consentimento": consent.get((p.tenant, p.user), False),
                    "preferencias": self._preferences(db, p), "registros_autoria_propria": records,
                    "contagens_auditoria_propria_antes_exportacao": counts,
                    "escopo": "dados_sinteticos_selecionados"}

    def close_my_account(self, token, confirm, password, code):
        """Self-closure with fresh password/TOTP, logical disable and purge."""
        if confirm is not True:
            raise Forbidden()
        if type(password) is not str or not 1 <= len(password) <= 128 or type(code) is not str or not TOTP_RE.fullmatch(code):
            raise Denied()
        # Resolve the owner from the current session before reserving a bounded
        # password attempt; never accept a target account from the caller.
        with self._transaction() as db:
            _, principal = self._principal_now(db, token)
        try:
            snapshot, valid = self._password_check(principal.tenant, principal.user, password)
        except UnicodeError:
            raise Denied() from None
        closed = False
        with self._transaction() as db:
            now, p = self._principal_now(db, token)
            if (p.tenant, p.user) != (principal.tenant, principal.user):
                raise Denied()
            current = self._current(db, p.tenant, p.user, snapshot, valid)
            if current is None or not self._consume_login_factor(db, current, code, now):
                self._audit(db, now, p.tenant, p.user, "privacy_closure_denied")
            else:
                self._delete(db, p.tenant, p.user)
                # Replace the live password verifier and salt, while retaining
                # the historical identity row and foreign-key references.
                changed = db.execute("""UPDATE identities SET active=0,generation=generation+1,
                        salt=?,password_hash=? WHERE tenant=? AND username=? AND active=1""",
                        (secrets.token_bytes(16), secrets.token_bytes(32), p.tenant, p.user)).rowcount
                if changed != 1:
                    raise Unavailable()
                for table in ("sessions", "login_codes", "mfa_factors", "module_grants"):
                    db.execute(f"DELETE FROM {table} WHERE tenant=? AND username=?", (p.tenant, p.user))
                self._audit(db, now, p.tenant, p.user, "privacy_account_closed")
                closed = True
        if not closed:
            raise Denied()
        return {"conta_desabilitada": True, "sessoes_revogadas": True,
                "preferencias_excluidas": True, "identidade_e_auditoria_retidas": True}
