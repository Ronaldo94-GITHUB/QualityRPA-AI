"""IND23 server authorization, explicit module grants, no real business data."""
import ast
import base64
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.identity import IdentityStore, Denied, Forbidden, Limited, Unavailable
from app.identity_mfa import MFAStore, totp_at, STEP
from app.identity_rbac import RBACStore, initialize_rbac
from app.rbac_policy import MODULES, RBAC_ROLES, LEGACY_ROUTES, READ_ONLY, OPERATIONS, allowed_actions
from app.portal import MODULE_PATHS


class PolicyTests(unittest.TestCase):
    def test_inventory_exact_and_complete(self):
        self.assertEqual(set(MODULES),{path[1:] for path in MODULE_PATHS})
        self.assertEqual(len(MODULES),28)
        main=Path(__file__).resolve().parents[1]/"app/main.py"
        routes=set()
        for n in ast.parse(main.read_text(encoding="utf-8")).body:
            if not isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)):
                continue
            for d in n.decorator_list:
                if (isinstance(d,ast.Call) and isinstance(d.func,ast.Attribute)
                    and isinstance(d.func.value,ast.Name) and d.func.value.id=="app"
                    and d.args and isinstance(d.args[0],ast.Constant)):
                    if d.args[0].value not in {"/health","/central"}:
                        routes.add((d.func.attr.upper(),d.args[0].value))
        self.assertEqual(routes,set(LEGACY_ROUTES))
        self.assertEqual(set(LEGACY_ROUTES.values()),set(MODULES))

    def test_matrix_six_roles_every_module(self):
        self.assertEqual(set(RBAC_ROLES),{"administrador","gestor","analista","operador","auditor","leitor"})
        for module in MODULES:
            for role in RBAC_ROLES:
                with self.subTest(module=module,role=role):
                    expected={"ler"}
                    if role in {"administrador","auditor"}: expected.add("auditar")
                    if module not in READ_ONLY:
                        if role=="gestor": expected.add("revisar")
                        if role=="analista" or (role=="operador" and module in OPERATIONS):
                            expected.update(("criar","enviar"))
                    self.assertEqual(allowed_actions(role,module),expected)
        self.assertEqual(allowed_actions("superuser","estoque"),set())
        self.assertEqual(allowed_actions("administrador","*"),set())


class RBACCoreTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"rbac.sqlite"
        self.master=secrets.token_bytes(32)
        self.password=secrets.token_urlsafe(32)
        self.now=1_800_000_000
        initialize_rbac(self.path,self.master)
        self.store=self.reopen()

    def reopen(self):
        return RBACStore(self.path,self.master,clock=lambda:self.now)

    def account(self,role,user=None,tenant="DEMO-A",modules=("estoque",)):
        user=user or "DEMO-"+role.upper()
        enrolment=self.store.provision(tenant,user,role,self.password,modules)
        seed=base64.b32decode(enrolment.manual_seed)
        self.store.activate(tenant,user,self.password,totp_at(seed,self.now//STEP))
        self.now+=STEP
        token=self.store.login(tenant,user,self.password,totp_at(seed,self.now//STEP))
        return token,enrolment

    def login_again(self,user,enrolment,tenant="DEMO-A"):
        self.now+=STEP
        return self.store.login(tenant,user,self.password,
            totp_at(base64.b32decode(enrolment.manual_seed),self.now//STEP))

    def test_no_implicit_admin_grant_and_scope_validation(self):
        token,_=self.account("administrador",modules=())
        self.assertTrue(self.store.whoami(token)["rbac_verified"])
        self.assertEqual(self.store.catalogue(token)["modulos"],[])
        with self.assertRaises(Forbidden): self.store.list_records(token,"estoque")
        with self.assertRaises(Forbidden): self.store.create_record(token,"estoque")
        for modules in (("*",),("estoque","estoque"),("unknown",)):
            with self.subTest(modules=modules),self.assertRaises(ValueError):
                self.store.provision("DEMO-A","DEMO-INVALID","leitor",self.password,modules)

    def test_every_module_grant_enforced_server_side(self):
        all_token,_=self.account("leitor",modules=tuple(MODULES))
        restricted,_=self.account("leitor",user="DEMO-RESTRICT",modules=("estoque",))
        self.assertEqual(len(self.store.catalogue(all_token)["modulos"]),28)
        for module in MODULES:
            with self.subTest(module=module):
                self.assertEqual(self.store.list_records(all_token,module)["registros"],[])
                with self.assertRaises(Forbidden): self.store.create_record(all_token,module)
                if module!="estoque":
                    with self.assertRaises(Forbidden): self.store.list_records(restricted,module)
        self.assertEqual(self.store.list_records(restricted,"estoque")["registros"],[])

    def test_workflow_and_separation_of_duties(self):
        analyst,_=self.account("analista")
        manager,_=self.account("gestor")
        reader,_=self.account("leitor")
        item=self.store.create_record(analyst,"estoque")
        ident=item["id"]
        self.assertFalse(item["execucao_operacional"])
        self.assertEqual(item["status"],"rascunho")
        with self.assertRaises(Forbidden): self.store.review_record(manager,"estoque",ident,"validado_demo")
        with self.assertRaises(Forbidden): self.store.submit_record(manager,"estoque",ident)
        with self.assertRaises(Forbidden): self.store.create_record(reader,"estoque")
        self.assertEqual(self.store.submit_record(analyst,"estoque",ident)["status"],"enviado")
        with self.assertRaises(Forbidden): self.store.review_record(analyst,"estoque",ident,"validado_demo")
        result=self.store.review_record(manager,"estoque",ident,"validado_demo")
        self.assertEqual(result["status"],"validado_demo")
        self.assertEqual(result["revisor_demo"],"DEMO-GESTOR")
        with self.assertRaises(Forbidden): self.store.review_record(manager,"estoque",ident,"rejeitado_demo")
        self.assertEqual(self.store.list_records(reader,"estoque")["registros"][0]["id"],ident)

    def test_same_tenant_other_owner_and_cross_tenant_record_denial(self):
        a,_=self.account("analista",user="DEMO-ANALISTA",modules=("estoque","compras"))
        b,_=self.account("analista",user="DEMO-COLEGA")
        c,_=self.account("analista",user="DEMO-ANALISTA",tenant="DEMO-B")
        d,_=self.account("gestor",tenant="DEMO-B")
        ident=self.store.create_record(a,"estoque")["id"]
        self.assertEqual(self.store.list_records(c,"estoque")["registros"],[])
        for token,module in ((b,"estoque"),(c,"estoque"),(a,"compras")):
            with self.assertRaises(Forbidden): self.store.submit_record(token,module,ident)
        self.store.submit_record(a,"estoque",ident)
        with self.assertRaises(Forbidden): self.store.review_record(d,"estoque",ident,"validado_demo")

    def test_role_change_revokes_sessions_and_cannot_self_review(self):
        a,enrolment=self.account("analista")
        ident=self.store.create_record(a,"estoque")["id"]
        self.store.submit_record(a,"estoque",ident)
        self.store.set_scope("DEMO-A","DEMO-ANALISTA","gestor",("estoque",))
        with self.assertRaises(Denied): self.reopen().catalogue(a)
        manager=self.login_again("DEMO-ANALISTA",enrolment)
        with self.assertRaises(Forbidden): self.store.review_record(manager,"estoque",ident,"validado_demo")
        self.store.set_scope("DEMO-A","DEMO-ANALISTA","leitor",())
        with self.assertRaises(Denied): self.reopen().catalogue(manager)
        fresh=self.login_again("DEMO-ANALISTA",enrolment)
        self.assertEqual(self.store.catalogue(fresh)["modulos"],[])

    def test_operator_and_sensitive_read_only_modules(self):
        modules=("estoque","comercial","erp","automacao")
        operator,_=self.account("operador",modules=modules)
        analyst,_=self.account("analista",modules=modules)
        admin,_=self.account("administrador",modules=modules)
        self.store.create_record(operator,"estoque")
        for token,module in ((operator,"comercial"),(operator,"erp"),(analyst,"erp"),(analyst,"automacao"),(admin,"estoque")):
            with self.subTest(module=module),self.assertRaises(Forbidden):
                self.store.create_record(token,module)

    def test_audit_scope_and_denial_recorded(self):
        a,_=self.account("analista")
        audit,_=self.account("auditor")
        admin,_=self.account("administrador",modules=("compras",))
        ident=self.store.create_record(a,"estoque")["id"]
        with self.assertRaises(Forbidden): self.store.create_record(audit,"estoque")
        events=self.store.module_audit(audit,"estoque")["eventos"]
        self.assertTrue(any("criar:permitido:"+ident in e["evento"] for e in events))
        self.assertTrue(any("criar:negado" in e["evento"] for e in events))
        with self.assertRaises(Forbidden): self.store.module_audit(admin,"estoque")
        self.assertFalse(any(e["evento"].startswith("rbac:") for e in self.store.list_audit(admin)))

    def test_atomic_review_and_audit_failure(self):
        analyst,_=self.account("analista")
        manager,_=self.account("gestor")
        with patch.object(self.store,"_audit",side_effect=Unavailable):
            with self.assertRaises(Unavailable): self.store.create_record(analyst,"estoque")
        self.assertEqual(self.store.list_records(analyst,"estoque")["registros"],[])
        ident=self.store.create_record(analyst,"estoque")["id"]
        self.store.submit_record(analyst,"estoque",ident)
        def review(_):
            try:
                return self.reopen().review_record(manager,"estoque",ident,"validado_demo")
            except Forbidden:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(r is not None for r in pool.map(review,range(2))),1)

    def test_quotas_and_downgrade_fail_closed(self):
        a,_=self.account("analista")
        with patch("app.identity_rbac.MAX_PER_TENANT",1):
            self.store.create_record(a,"estoque")
            with self.assertRaises(Limited): self.store.create_record(a,"estoque")
        with self.assertRaises(Unavailable): MFAStore(self.path,self.master).whoami(a)
        with self.assertRaises(Unavailable): IdentityStore(self.path).whoami(a)
        with self.assertRaises(Unavailable): RBACStore(self.path,secrets.token_bytes(32)).whoami(a)

    def test_recovery_preserves_scope_but_revokes_session(self):
        a,e=self.account("analista")
        renewed=self.store.recover("DEMO-A","DEMO-ANALISTA",self.password,e.recovery_codes[0])
        with self.assertRaises(Denied): self.store.catalogue(a)
        self.now+=STEP
        self.store.activate("DEMO-A","DEMO-ANALISTA",self.password,
                            totp_at(base64.b32decode(renewed.manual_seed),self.now//STEP))
        new=self.login_again("DEMO-ANALISTA",renewed)
        self.assertEqual([m["modulo"] for m in self.store.catalogue(new)["modulos"]],["estoque"])
