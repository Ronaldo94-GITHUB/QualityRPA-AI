"""IND32-D6 one-shot process boundary; synthetic lab only, not OS isolation.

Every worker receives only a single tenant's purpose-specific secret through
stdin. The trusted parent still owns all credentials; same-UID compromise is
outside this pilot. No general SQL or arbitrary worker commands are accepted.
"""
from dataclasses import asdict
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from types import MappingProxyType

from app.identity import Unavailable
from app.quality_execution import Approval
from app.quality_versioned_proof import KeyVersion,VersionedProof,versioned_payload
from app.quality_approval_proof import TENANTS,VALIDITY,canonical
from app.quality_reconciliation import Receipt
from scripts.ci_postgres_rls import RUNTIME,DATABASE,TOKEN
from scripts.ci_quality_scoped_roles import READERS,ScopedReceiptReader
from scripts.ci_quality_versioned_proof import SocketVersionedTransport

ROOT=Path(__file__).resolve().parents[1]
MODULE="scripts.ci_quality_process_boundary"
LIMIT=8192
MODES=frozenset(("sign","execute","read"))
HEX=re.compile(r"[a-f0-9]{64}")
INTENT=re.compile(r"[a-f0-9]{32}")
APPROVAL_FIELDS=frozenset(("tenant","record","intent","instance","tag","author","reviewer","version"))


def reject_duplicates(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise Unavailable()
        result[key]=value
    return result


def unpack(raw):
    if type(raw) is not bytes or not 0<len(raw)<=LIMIT:
        raise Unavailable()
    try:
        return json.loads(raw.decode("ascii"),object_pairs_hook=reject_duplicates,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError,UnicodeError,RecursionError):
        raise Unavailable() from None


def exact(data,fields):
    if type(data) is not dict or set(data)!=set(fields):
        raise Unavailable()
    return data


def pack(data):
    raw=json.dumps(data,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
    if len(raw)>LIMIT:
        raise Unavailable()
    return raw


def approval(data):
    a=Approval(**exact(data,APPROVAL_FIELDS))
    canonical(a,1)
    return a


def proof(data):
    data=exact(data,("approval","version","expires","mac"))
    a=approval(data["approval"])
    versioned_payload(a,data["version"],data["expires"])
    if type(data["mac"]) is not str or not HEX.fullmatch(data["mac"]):
        raise Unavailable()
    return VersionedProof(a,data["version"],data["expires"],data["mac"])


def minimal_env():
    return {"PATH":os.defpath,"LC_ALL":"C","LANG":"C","PYTHONNOUSERSITE":"1","PYTHONDONTWRITEBYTECODE":"1"}


def invoke(mode,request):
    if type(mode) is not str or mode not in MODES:
        raise Unavailable()
    result=subprocess.run([sys.executable,"-s","-m",MODULE,mode],cwd=ROOT,
        input=pack(request),capture_output=True,env=minimal_env(),close_fds=True,
        timeout=30,check=False)
    if result.returncode or result.stderr:
        raise Unavailable()
    return unpack(result.stdout)


def sign_request(data,*,clock=time.time):
    data=exact(data,("approval","version","key"))
    a=approval(data["approval"])
    if type(data["key"]) is not str or not HEX.fullmatch(data["key"]):
        raise Unavailable()
    now=clock()
    if type(now) not in (int,float) or not 0<now<9_999_999_970:
        raise Unavailable()
    expires=int(now)+VALIDITY
    payload=versioned_payload(a,data["version"],expires)
    mac=hmac.new(bytes.fromhex(data["key"]),payload,hashlib.sha256).hexdigest()
    return asdict(VersionedProof(a,data["version"],expires,mac))


class SingleRoleSocket:
    """Child-side one-purpose, one-tenant local socket; no generic admin login."""

    def __init__(self,data,tenant,mode):
        exact(data,("bins","socket","password"))
        if type(tenant) is not str or tenant not in TENANTS or mode not in ("execute","read"):
            raise Unavailable()
        if any(type(data[x]) is not str for x in data) or not TOKEN.fullmatch(data["password"]):
            raise Unavailable()
        bins=Path(data["bins"])
        socket=Path(data["socket"])
        # Restrict to this lab's Unix socket layout; no remote host or DSN.
        if not re.fullmatch(r"/usr/lib/postgresql/[0-9]+/bin",str(bins)):
            raise Unavailable()
        if socket.parent.parent!=Path("/tmp") or not socket.parent.name.startswith("qrp32d6-") or socket.name!="socket" or socket.resolve()!=socket or not socket.is_dir():
            raise Unavailable()
        if not (socket/".s.PGSQL.5432").is_socket():
            raise Unavailable()
        index=0 if tenant=="DEMO-A" else 1
        self._role=(RUNTIME if mode=="execute" else READERS)[index]
        self._psql=bins/"psql"
        self._socket=socket
        self._password=data["password"]

    def __repr__(self):
        return "<SingleRoleSocket redacted>"

    def sql(self,role,sql):
        if role!=self._role:
            raise Unavailable()
        env=minimal_env()
        env["PGPASSWORD"]=self._password
        result=subprocess.run([str(self._psql),"-X","-qAt","--no-password","--set=ON_ERROR_STOP=1",
            "-h",str(self._socket),"-U",role,"-d",DATABASE],input=sql,text=True,
            capture_output=True,env=env,close_fds=True,timeout=15,check=False)
        if result.returncode or result.stderr or len(result.stdout)>LIMIT:
            raise Unavailable()
        return result.stdout.strip().splitlines()


def execute_request(data):
    data=exact(data,("proof","connection"))
    p=proof(data["proof"])
    client=SingleRoleSocket(data["connection"],p.approval.tenant,"execute")
    return {"result":SocketVersionedTransport(client).submit(p)}


def read_request(data):
    data=exact(data,("tenant","intent","connection"))
    tenant,i=data["tenant"],data["intent"]
    if type(i) is not str or not INTENT.fullmatch(i):
        raise Unavailable()
    client=SingleRoleSocket(data["connection"],tenant,"read")
    receipt=ScopedReceiptReader(client).read_receipt(tenant,i)
    return {"receipt":None if receipt is None else asdict(receipt)}


class ProcessSigner:
    def __init__(self,keys):
        if set(keys)!=TENANTS:
            raise Unavailable()
        if any(type(k) is not KeyVersion or type(k.version) is not int or not 1<=k.version<=999999999
               or type(k.key) is not bytes or len(k.key)!=32 for k in keys.values()):
            raise Unavailable()
        if len({k.key for k in keys.values()})!=len(TENANTS):
            raise Unavailable()
        self._keys=MappingProxyType(dict(keys))

    def issue(self,a):
        canonical(a,1)
        k=self._keys[a.tenant]
        returned=proof(invoke("sign",{"approval":asdict(a),"version":k.version,"key":k.key.hex()}))
        if returned.approval!=a or returned.version!=k.version:
            raise Unavailable()
        return returned

    def __repr__(self):
        return "<ProcessSigner redacted>"


class ProcessService:
    def __init__(self,bins,socket,purpose,credentials):
        if purpose not in ("execute","read") or set(credentials)!=TENANTS:
            raise Unavailable()
        if any(type(k) is not str or not TOKEN.fullmatch(k) for k in credentials.values()) or len(set(credentials.values()))!=len(TENANTS):
            raise Unavailable()
        self._bins=str(bins)
        self._socket=str(socket)
        self._purpose=purpose
        self._credentials=MappingProxyType(dict(credentials))

    def _connection(self,tenant):
        if type(tenant) is not str or tenant not in TENANTS:
            raise Unavailable()
        return {"bins":self._bins,"socket":self._socket,"password":self._credentials[tenant]}

    def submit(self,p):
        if self._purpose!="execute" or type(p) is not VersionedProof:
            raise Unavailable()
        p=proof(asdict(p))
        reply=exact(invoke("execute",{"proof":asdict(p),"connection":self._connection(p.approval.tenant)}),("result",))["result"]
        if type(reply) is not str or reply not in ("committed","replay","denied"):
            raise Unavailable()
        return reply

    def read_receipt(self,tenant,identifier):
        if self._purpose!="read" or type(identifier) is not str or not INTENT.fullmatch(identifier):
            raise Unavailable()
        result=exact(invoke("read",{"tenant":tenant,"intent":identifier,"connection":self._connection(tenant)}),("receipt",))["receipt"]
        if result is None:
            return None
        result=exact(result,("approval","to_version","state"))
        a=approval(result["approval"])
        if a.tenant!=tenant or a.intent!=identifier or type(result["to_version"]) is not int or result["to_version"]!=2 or result["state"]!="vigente":
            raise Unavailable()
        return Receipt(a,2,"vigente")

    def __repr__(self):
        return "<ProcessService redacted>"


def worker():
    if len(sys.argv)!=2 or sys.argv[1] not in MODES:
        raise Unavailable()
    request=unpack(sys.stdin.buffer.read(LIMIT+1))
    mode=sys.argv[1]
    result={"sign":sign_request,"execute":execute_request,"read":read_request}[mode](request)
    sys.stdout.buffer.write(pack(result))


if __name__=="__main__":
    try:
        worker()
    except Exception:
        # No traceback, request data, SQL, credentials or secret values.
        print("IND32D6 worker unavailable",file=sys.stderr)
        sys.exit(1)
