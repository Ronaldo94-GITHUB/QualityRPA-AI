"""IND23: isolated MFA-backed RBAC and synthetic workflow store.

No import or callable from legacy business modules. No actual executions.
"""
import secrets
from app.identity import (_initialize, _validate_demo, Denied, Forbidden, Limited,
                          AUDIT_TTL, configured_path)
from app.identity_mfa import (MFAStore, MFA_TABLES, _configure_mfa, _master_ok, load_master)
from app.rbac_policy import MODULES, RBAC_ROLES, ACTIONS, allowed_actions

RBAC_SCHEMA = 3
RBAC_TABLES = MFA_TABLES | {"module_grants","synthetic_records"}
MAX_RECORDS = 2000
MAX_PER_TENANT = 500
MAX_RESULT = 100


def _configure_rbac(db, master):
    _configure_mfa(db,master)
    db.execute("""CREATE TABLE module_grants (
        tenant TEXT NOT NULL, username TEXT NOT NULL, module TEXT NOT NULL,
        PRIMARY KEY (tenant,username,module),
        FOREIGN KEY (tenant,username) REFERENCES identities(tenant,username))""")
    db.execute("""CREATE TABLE synthetic_records (
        tenant TEXT NOT NULL, module TEXT NOT NULL, record_id TEXT NOT NULL,
        owner TEXT NOT NULL, reviewer TEXT, state TEXT NOT NULL
            CHECK(state IN ('rascunho','enviado','validado_demo','rejeitado_demo')),
        created INTEGER NOT NULL, updated INTEGER NOT NULL,
        PRIMARY KEY (tenant,module,record_id),
        FOREIGN KEY (tenant,owner) REFERENCES identities(tenant,username),
        FOREIGN KEY (tenant,reviewer) REFERENCES identities(tenant,username),
        CHECK(reviewer IS NULL OR reviewer<>owner))""")
    db.execute("CREATE INDEX synthetic_records_scope ON synthetic_records(tenant,module,updated,record_id)")


def initialize_rbac(path, master):
    _master_ok(master)
    _initialize(path,RBAC_SCHEMA,lambda db: _configure_rbac(db,master))


def _scope(role,modules):
    if role not in RBAC_ROLES or not isinstance(modules,(list,tuple)) or len(modules)>len(MODULES):
        raise ValueError("Invalid role or explicit module scope")
    if any(not isinstance(m,str) or m not in MODULES for m in modules) or len(set(modules))!=len(modules):
        raise ValueError("Invalid or duplicate module")
    return tuple(sorted(modules))


def _record(row):
    return {"id":row["record_id"],"modulo":row["module"],"autor_demo":row["owner"],
            "revisor_demo":row["reviewer"],"status":row["state"],
            "criado_unix":row["created"],"atualizado_unix":row["updated"],
            "dados_sinteticos":True,"execucao_operacional":False}


class RBACStore(MFAStore):
    schema_version = RBAC_SCHEMA
    tables = RBAC_TABLES
    roles = RBAC_ROLES

    def provision(self,tenant,user,role,password,modules=()):
        modules=_scope(role,modules)
        def configure(db):
            db.executemany("INSERT INTO module_grants VALUES(?,?,?)",
                           [(tenant,user,m) for m in modules])
        return super()._provision(tenant,user,role,password,configure)

    def set_scope(self,tenant,user,role,modules):
        """Trusted offline operator only; no HTTP privilege-grant endpoint."""
        _validate_demo(tenant)
        _validate_demo(user)
        modules=_scope(role,modules)
        with self._transaction() as db:
            self._assert_active_tenant(db,tenant)
            if db.execute("""UPDATE identities SET role=?,generation=generation+1
                          WHERE tenant=? AND username=? AND active=1""",
                          (role,tenant,user)).rowcount!=1:
                raise Denied()
            db.execute("DELETE FROM module_grants WHERE tenant=? AND username=?",(tenant,user))
            db.executemany("INSERT INTO module_grants VALUES(?,?,?)",[(tenant,user,m) for m in modules])
            db.execute("DELETE FROM sessions WHERE tenant=? AND username=?",(tenant,user))
            self._audit(db,self._now(),tenant,user,"rbac_scope_changed_sessions_revoked")

    def whoami(self,token):
        return {**super().whoami(token),"rbac_verified":True,"operacoes_reais_autorizadas":False}

    def catalogue(self,token):
        with self._transaction() as db:
            principal=self._principal(db,token,self._now(),"modulos.consultar")
            modules=[]
            for row in db.execute("""SELECT module FROM module_grants
                WHERE tenant=? AND username=? ORDER BY module""",(principal.tenant,principal.user)):
                module=row["module"]
                if module in MODULES:
                    modules.append({"modulo":module,"titulo":MODULES[module],
                                    "acoes":sorted(allowed_actions(principal.role,module))})
            return {"modulos":modules,"modo":"rbac_piloto_sintetico",
                    "execucao_operacional":False,"producao_autorizada":False}

    def _operate(self,token,module,action,operation):
        if not isinstance(module,str) or module not in MODULES or action not in ACTIONS:
            raise Forbidden()
        result=None
        limited=False
        with self._transaction() as db:
            now=self._now()
            principal=self._principal(db,token,now,"modulos.consultar")
            grant=db.execute("""SELECT 1 FROM module_grants WHERE tenant=? AND username=? AND module=?""",
                             (principal.tenant,principal.user,module)).fetchone()
            if grant and action in allowed_actions(principal.role,module):
                db.execute("SAVEPOINT rbac_operation")
                try:
                    result=operation(db,principal,now)
                except Limited:
                    limited=True
                if result is None:
                    db.execute("ROLLBACK TO rbac_operation")
                db.execute("RELEASE rbac_operation")
            event="rbac:"+module+":"+action+":"+("limitado" if limited else "permitido" if result is not None else "negado")
            if isinstance(result,dict) and "id" in result:
                event+=":"+result["id"]
            self._audit(db,now,principal.tenant,principal.user,event)
        if limited:
            raise Limited()
        if result is None:
            raise Forbidden()
        return result

    def list_records(self,token,module):
        def operation(db,p,now):
            rows=db.execute("""SELECT * FROM synthetic_records WHERE tenant=? AND module=?
                               ORDER BY updated DESC,record_id LIMIT ?""",(p.tenant,module,MAX_RESULT))
            return {"registros":[_record(r) for r in rows],"execucao_operacional":False}
        return self._operate(token,module,"ler",operation)

    def create_record(self,token,module):
        def operation(db,p,now):
            if (db.execute("SELECT count(*) FROM synthetic_records").fetchone()[0]>=MAX_RECORDS
                or db.execute("SELECT count(*) FROM synthetic_records WHERE tenant=?",(p.tenant,)).fetchone()[0]>=MAX_PER_TENANT):
                raise Limited()
            record_id="DEMO-R-"+secrets.token_hex(16)
            db.execute("""INSERT INTO synthetic_records(tenant,module,record_id,owner,state,created,updated)
                          VALUES(?,?,?,?,?,?,?)""",(p.tenant,module,record_id,p.user,"rascunho",now,now))
            return _record(db.execute("SELECT * FROM synthetic_records WHERE tenant=? AND module=? AND record_id=?",
                                      (p.tenant,module,record_id)).fetchone())
        return self._operate(token,module,"criar",operation)

    def submit_record(self,token,module,record_id):
        def operation(db,p,now):
            changed=db.execute("""UPDATE synthetic_records SET state='enviado',updated=?
               WHERE tenant=? AND module=? AND record_id=? AND owner=? AND state='rascunho'""",
               (now,p.tenant,module,record_id,p.user)).rowcount
            if changed!=1:
                return None
            return _record(db.execute("SELECT * FROM synthetic_records WHERE tenant=? AND module=? AND record_id=?",
                                      (p.tenant,module,record_id)).fetchone())
        return self._operate(token,module,"enviar",operation)

    def review_record(self,token,module,record_id,decision):
        if decision not in {"validado_demo","rejeitado_demo"}:
            raise Forbidden()
        def operation(db,p,now):
            changed=db.execute("""UPDATE synthetic_records SET state=?,reviewer=?,updated=?
               WHERE tenant=? AND module=? AND record_id=? AND owner<>? AND state='enviado'""",
               (decision,p.user,now,p.tenant,module,record_id,p.user)).rowcount
            if changed!=1:
                return None
            return _record(db.execute("SELECT * FROM synthetic_records WHERE tenant=? AND module=? AND record_id=?",
                                      (p.tenant,module,record_id)).fetchone())
        return self._operate(token,module,"revisar",operation)

    def module_audit(self,token,module):
        def operation(db,p,now):
            rows=db.execute("""SELECT at,username,event FROM identity_audit
                WHERE tenant=? AND at>=? AND event LIKE ? ORDER BY id DESC LIMIT ?""",
                (p.tenant,now-AUDIT_TTL,"rbac:"+module+":%",MAX_RESULT))
            return {"eventos":[{"momento_unix":r["at"],"usuario_demo":r["username"],"evento":r["event"]}
                               for r in rows],"execucao_operacional":False}
        return self._operate(token,module,"auditar",operation)

    def list_audit(self,token):
        # Tenant identity administrators may inspect identity events. Module
        # events are accessible only via the separate explicit module grant.
        with self._transaction() as db:
            p=self._principal(db,token,self._now(),"auditoria.listar")
            return [{"momento_unix":r["at"],"usuario_demo":r["username"],"evento":r["event"]}
                    for r in db.execute("""SELECT at,username,event FROM identity_audit
                        WHERE tenant=? AND at>=? AND event NOT LIKE 'rbac:%'
                        ORDER BY id DESC LIMIT 100""",(p.tenant,self._now()-AUDIT_TTL))]


def configured_rbac_store():
    return RBACStore(configured_path(),load_master())
