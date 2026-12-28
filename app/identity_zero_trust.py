"""IND24: explicit synthetic tenant lifecycle, continuous authorisation.

This is a new isolated SQLite pilot, not PostgreSQL RLS or production IAM.
"""
from app.identity import (_initialize, _validate_demo, Denied, Forbidden, Limited,
                          configured_path)
from app.identity_mfa import _master_ok, load_master
from app.identity_rbac import RBACStore, RBAC_TABLES, _configure_rbac

ZT_SCHEMA = 4
ZT_TABLES = RBAC_TABLES | {"tenants"}
MAX_TENANTS = 20
TRANSITIONS = {
    ("active", "suspended"), ("suspended", "active"),
    ("active", "retired"), ("suspended", "retired"),
}


def initialize_zero_trust(path, master):
    _master_ok(master)

    def configure(db):
        _configure_rbac(db, master)
        db.execute("""CREATE TABLE tenants (
            tenant TEXT PRIMARY KEY NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('active','suspended','retired')),
            generation INTEGER NOT NULL CHECK(generation>=1),
            created INTEGER NOT NULL, updated INTEGER NOT NULL
        )""")
        # Database-side identity registry constraints complement (not replace)
        # per-operation authorisation. Existing composite FKs cover child rows.
        db.execute("""CREATE TRIGGER identity_tenant_required
            BEFORE INSERT ON identities WHEN NOT EXISTS (
                SELECT 1 FROM tenants WHERE tenant=NEW.tenant AND status='active')
            BEGIN SELECT RAISE(ABORT,'Tenant not available'); END""")
        db.execute("""CREATE TRIGGER identity_tenant_immutable
            BEFORE UPDATE OF tenant ON identities WHEN NEW.tenant<>OLD.tenant
            BEGIN SELECT RAISE(ABORT,'Tenant immutable'); END""")
        db.execute("""CREATE TRIGGER tenant_no_delete
            BEFORE DELETE ON tenants
            BEGIN SELECT RAISE(ABORT,'Tenant lifecycle required'); END""")
        db.execute("""CREATE TRIGGER tenant_identifier_immutable
            BEFORE UPDATE OF tenant ON tenants WHEN NEW.tenant<>OLD.tenant
            BEGIN SELECT RAISE(ABORT,'Tenant immutable'); END""")
        db.execute("""CREATE TRIGGER tenant_retired_terminal
            BEFORE UPDATE OF status ON tenants WHEN OLD.status='retired' AND NEW.status<>'retired'
            BEGIN SELECT RAISE(ABORT,'Tenant retired'); END""")
    _initialize(path, ZT_SCHEMA, configure)


class ZeroTrustStore(RBACStore):
    schema_version = ZT_SCHEMA
    tables = ZT_TABLES

    @staticmethod
    def _active_tenant(db, tenant):
        return db.execute("SELECT generation FROM tenants WHERE tenant=? AND status='active'",
                          (tenant,)).fetchone()

    def _assert_active_tenant(self, db, tenant):
        row = self._active_tenant(db, tenant)
        if row is None:
            raise Denied()
        return row["generation"]

    def register_tenant(self, tenant):
        """Trusted local operator only; no HTTP registration or implicit tenant."""
        _validate_demo(tenant)
        with self._transaction() as db:
            if db.execute("SELECT 1 FROM tenants WHERE tenant=?", (tenant,)).fetchone():
                raise Forbidden()
            if db.execute("SELECT count(*) FROM tenants").fetchone()[0] >= MAX_TENANTS:
                raise Limited()
            now = self._now()
            db.execute("INSERT INTO tenants VALUES(?,'active',1,?,?)", (tenant,now,now))
            self._audit(db,now,tenant,None,"tenant_registered")

    def transition_tenant(self, tenant, target):
        """Offline emergency suspension/resume/terminal retirement.

        Serialised with login, MFA recovery, scope changes and record operations.
        Sessions and in-flight authentication snapshots become invalid. No
        physical deletion, no financial/industrial action.
        """
        _validate_demo(tenant)
        if not isinstance(target,str) or target not in {"active","suspended","retired"}:
            raise ValueError("Invalid tenant state")
        with self._transaction() as db:
            row = db.execute("SELECT status FROM tenants WHERE tenant=?", (tenant,)).fetchone()
            if row is None or (row["status"],target) not in TRANSITIONS:
                raise Forbidden()
            now = self._now()
            db.execute("UPDATE tenants SET status=?,generation=generation+1,updated=? WHERE tenant=?",
                       (target,now,tenant))
            # Increment every identity generation as well as deleting sessions:
            # a password verification that started before suspend/resume cannot
            # complete against a newly active tenant with its old snapshot.
            db.execute("UPDATE identities SET generation=generation+1 WHERE tenant=?", (tenant,))
            db.execute("DELETE FROM sessions WHERE tenant=?", (tenant,))
            if target == "retired":
                db.execute("UPDATE identities SET active=0 WHERE tenant=?", (tenant,))
                db.execute("DELETE FROM login_codes WHERE tenant=?", (tenant,))
                db.execute("DELETE FROM mfa_factors WHERE tenant=?", (tenant,))
                db.execute("DELETE FROM module_grants WHERE tenant=?", (tenant,))
            self._audit(db,now,tenant,None,"tenant_"+target+"_sessions_revoked")

    def _current(self,db,tenant,user,snapshot,valid):
        # Activation and offline recovery must also respect tenant status.
        if not self._active_tenant(db,tenant):
            return None
        return super()._current(db,tenant,user,snapshot,valid)

    def _consume_login_factor(self,db,row,code,now):
        if not self._active_tenant(db,row["tenant"]):
            return False
        return super()._consume_login_factor(db,row,code,now)

    def _principal(self,db,token,now,permission):
        principal = super()._principal(db,token,now,permission)
        self._assert_active_tenant(db,principal.tenant)
        factor = db.execute("SELECT confirmed FROM mfa_factors WHERE tenant=? AND username=?",
                            (principal.tenant,principal.user)).fetchone()
        if not factor or factor["confirmed"] != 1:
            raise Denied()
        return principal

    def whoami(self,token):
        # Revalidate within the same transaction before disclosing tenant state.
        with self._transaction() as db:
            p = self._principal(db,token,self._now(),"identidade.propria")
            generation = self._assert_active_tenant(db,p.tenant)
            return {**p.public(),"mfa":"totp","mfa_verified":True,"rbac_verified":True,
                    "tenant_verified":True,"tenant_generation":generation,
                    "operacoes_reais_autorizadas":False,
                    "modo":"zero_trust_piloto_sintetico"}


def configured_zero_trust_store():
    return ZeroTrustStore(configured_path(),load_master())
