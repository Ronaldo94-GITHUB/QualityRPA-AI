"""Local HTTP surface for the identity pilot; never opens industrial ledgers."""
from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse
from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field
import os

from app.identity import (IdentityStore, configured_path, Denied, Forbidden,
                          Limited, Unavailable)
from app.identity_mfa import MFAStore, configured_mfa_store
from app.security_boundary import DASHBOARD_CSP

PREFIX = "/api/v3/seguranca"


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    empresa_demo: str = Field(pattern=r"^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$", max_length=29)
    usuario_demo: str = Field(pattern=r"^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$", max_length=29)
    senha: str = Field(min_length=1, max_length=128, repr=False)
    codigo_unico: str | None = Field(default=None, pattern=r"^[a-f0-9]{32}$", repr=False)
    codigo_totp: str | None = Field(default=None, pattern=r"^[0-9]{6}$", repr=False)


def _store():
    mode = os.environ.get("QUALITYRPA_IDENTITY_MODE")
    if mode == "mfa_pilot":
        return configured_mfa_store()
    if mode != "pilot":
        raise HTTPException(404,"Not found")
    return IdentityStore(configured_path())


def _run(operation):
    try:
        return operation(_store())
    except Denied:
        raise HTTPException(401,"Invalid credentials or expired session",
                            headers={"WWW-Authenticate":"Bearer"}) from None
    except Forbidden:
        raise HTTPException(403,"Access denied") from None
    except Limited:
        raise HTTPException(429,"Try again later") from None
    except (Unavailable, ValueError, UnicodeError):
        raise HTTPException(503,"Identity pilot unavailable") from None


def _bearer(request):
    header=request.headers.get("authorization","")
    scheme,sep,token=header.partition(" ")
    if not sep or scheme.lower()!="bearer":
        raise HTTPException(401,"Invalid credentials or expired session",
                            headers={"WWW-Authenticate":"Bearer"})
    return token


def access_page():
    mode = os.environ.get("QUALITYRPA_IDENTITY_MODE")
    if mode not in {"pilot", "mfa_pilot"}:
        raise HTTPException(404,"Not found")
    html = Path(__file__).with_name("identity.html").read_text(encoding="utf-8")
    if mode == "mfa_pilot":
        html = html.replace('data-factor="codigo_unico"', 'data-factor="codigo_totp"')
        html = html.replace('Código de uso único', 'Código do aplicativo autenticador (6 dígitos)')
        html = html.replace('pattern="[a-f0-9]{32}" minlength="32" maxlength="32"',
                            'pattern="[0-9]{6}" minlength="6" maxlength="6" inputmode="numeric"')
    return HTMLResponse(html, headers={"Content-Security-Policy":DASHBOARD_CSP})


def login(data: Login):
    def operation(store):
        mfa = isinstance(store,MFAStore)
        if mfa:
            if data.codigo_totp is None or data.codigo_unico is not None:
                raise Denied()
            code = data.codigo_totp
        else:
            if data.codigo_unico is None or data.codigo_totp is not None:
                raise Denied()
            code = data.codigo_unico
        return {"access_token":store.login(data.empresa_demo,data.usuario_demo,data.senha,code),
                "token_type":"Bearer","modo":"piloto_local_sintetico","acesso_dados_operacionais":False,
                "mfa_verified":mfa}
    return _run(operation)


def profile(request: Request):
    return _run(lambda store: store.whoami(_bearer(request)))


def users(request: Request):
    return _run(lambda store: {"usuarios": store.list_users(_bearer(request))})


def audit(request: Request):
    return _run(lambda store: {"eventos":store.list_audit(_bearer(request))})


def logout(request: Request):
    def operation(store):
        store.revoke(_bearer(request))
        return {"revogado":True}
    return _run(operation)


def revoke_sessions(request: Request):
    def operation(store):
        store.revoke(_bearer(request),all_sessions=True)
        return {"revogado":True}
    return _run(operation)


def install(app):
    # Explicit route registration keeps the existing application route inventory
    # flat across FastAPI versions and makes all reviewed endpoints discoverable.
    app.add_api_route("/seguranca", access_page, methods=["GET"], response_class=HTMLResponse,
                      include_in_schema=False)
    for suffix,endpoint,method in (
        ("/login",login,"POST"), ("/perfil",profile,"GET"), ("/usuarios",users,"GET"),
        ("/auditoria",audit,"GET"), ("/logout",logout,"POST"),
        ("/revogar-sessoes",revoke_sessions,"POST"),
    ):
        app.add_api_route(PREFIX+suffix,endpoint,methods=[method],include_in_schema=False)
