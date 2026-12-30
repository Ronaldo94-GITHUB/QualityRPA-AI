"""IND33-D1: one-shot document workers; logical credential separation only."""
from dataclasses import asdict
from datetime import date
import hashlib
import hmac
from pathlib import Path
import re
import subprocess
import sys
import time
from types import MappingProxyType

from app.identity import Forbidden,Unavailable
from app.quality_document_lifecycle import HEX,TENANTS,Review,_review
from app.quality_document_proof import DocumentProof,VALIDITY,payload,validate_issued
from app.quality_document_reconciliation import FamilyReceipt,receipt_digest
from app.quality_review import INTENT
from app.quality_versioned_proof import KeyVersion
from scripts.ci_postgres_rls import DATABASE,RUNTIME,TOKEN
from scripts.ci_quality_scoped_roles import READERS
from scripts.ci_quality_process_boundary import LIMIT,exact,minimal_env,pack,unpack
from scripts.ci_quality_signed_families import statement
from scripts.ci_quality_document_families import tx
from scripts.ci_quality_family_receipts import SocketFamilyReader

ROOT=Path(__file__).resolve().parents[1]
MODULE="scripts.ci_quality_document_process"
MODES=frozenset(("sign","execute","read"))
REVIEW_FIELDS=("tenant","record","operation","expected_version","intent","instance",
               "acceptance_tag","requester","reviewer","human_decision")
RECEIPT_FIELDS=("review","family","revision","to_state","to_version","replaced_record","decision_date","key_version","payload_digest")


def review(data):
    r=Review(**exact(data,REVIEW_FIELDS))
    _review(r)
    return r


def proof(data):
    f=exact(data,("review","key_version","issued","expires","mac"))
    r=review(f["review"])
    payload(r,f["key_version"],f["issued"],f["expires"])
    if type(f["mac"]) is not str or not HEX.fullmatch(f["mac"]):
        raise Unavailable()
    return DocumentProof(r,f["key_version"],f["issued"],f["expires"],f["mac"])


def receipt_data(receipt):
    data=asdict(receipt)
    data["decision_date"]=receipt.decision_date.isoformat()
    return data


def receipt_from_data(data,tenant,intent):
    f=exact(data,RECEIPT_FIELDS)
    r=review(f["review"])
    if r.tenant!=tenant or r.intent!=intent or type(f["decision_date"]) is not str:
        raise Unavailable()
    try:
        day=date.fromisoformat(f["decision_date"])
    except ValueError:
        raise Unavailable() from None
    if day.isoformat()!=f["decision_date"]:
        raise Unavailable()
    receipt=FamilyReceipt(r,f["family"],f["revision"],f["to_state"],f["to_version"],
        f["replaced_record"],day,f["key_version"],f["payload_digest"])
    receipt_digest(receipt,r)
    return receipt


def invoke(mode,request):
    if type(mode) is not str or mode not in MODES:
        raise Unavailable()
    try:
        result=subprocess.run([sys.executable,"-s","-m",MODULE,mode],cwd=ROOT,
            input=pack(request),capture_output=True,env=minimal_env(),close_fds=True,timeout=30,check=False)
        if result.returncode or result.stderr:
            raise Unavailable()
        return unpack(result.stdout)
    except (OSError,ValueError,subprocess.TimeoutExpired):
        raise Unavailable() from None


def sign_request(data,*,clock=time.time):
    f=exact(data,("review","key_version","key","issued","deadline"))
    r=review(f["review"])
    if (type(f["key"]) is not str or not HEX.fullmatch(f["key"])
        or type(f["issued"]) is not int or type(f["deadline"]) is not int):
        raise Unavailable()
    now=int(clock())
    issued=f["issued"]
    expires=min(issued+VALIDITY,f["deadline"])
    if not issued<=now<expires:
        raise Unavailable()
    raw=payload(r,f["key_version"],issued,expires)
    mac=hmac.new(bytes.fromhex(f["key"]),raw,hashlib.sha256).hexdigest()
    return asdict(DocumentProof(r,f["key_version"],issued,expires,mac))


class SingleDocumentSocket:
    def __init__(self,data,tenant,mode):
        exact(data,("bins","socket","password"))
        if type(tenant) is not str or tenant not in TENANTS or mode not in ("execute","read"):
            raise Unavailable()
        if any(type(data[x]) is not str for x in data) or not TOKEN.fullmatch(data["password"]):
            raise Unavailable()
        bins=Path(data["bins"])
        socket=Path(data["socket"])
        if not re.fullmatch(r"/usr/lib/postgresql/[0-9]+/bin",str(bins)):
            raise Unavailable()
        if (socket.parent.parent!=Path("/tmp") or not socket.parent.name.startswith("qrp33d1-")
            or socket.name!="socket" or socket.resolve()!=socket or not socket.is_dir()
            or not (socket/".s.PGSQL.5432").is_socket()):
            raise Unavailable()
        index=0 if tenant=="DEMO-A" else 1
        self._role=(RUNTIME if mode=="execute" else READERS)[index]
        self._psql=bins/"psql"
        self._socket=socket
        self._password=data["password"]

    def __repr__(self):
        return "<SingleDocumentSocket redacted>"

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
    f=exact(data,("proof","connection"))
    p=proof(f["proof"])
    client=SingleDocumentSocket(f["connection"],p.review.tenant,"execute")
    role=RUNTIME[0 if p.review.tenant=="DEMO-A" else 1]
    rows=client.sql(role,tx(p.review.tenant,statement(p)))
    if len(rows)!=1 or rows[0] not in ("committed","replay","denied"):
        raise Unavailable()
    return {"result":rows[0]}


def read_request(data):
    f=exact(data,("tenant","intent","connection"))
    client=SingleDocumentSocket(f["connection"],f["tenant"],"read")
    r=SocketFamilyReader(client).read_receipt(f["tenant"],f["intent"])
    return {"receipt":None if r is None else receipt_data(r)}


class ProcessDocumentSigner:
    """Trusted parent fixture supplies only the selected tenant key to child."""
    def __init__(self,keys):
        if set(keys)!=TENANTS or any(type(k) is not KeyVersion or type(k.version) is not int
            or not 1<=k.version<=999_999_999 or type(k.key) is not bytes or len(k.key)!=32 for k in keys.values()):
            raise Unavailable()
        if len({k.key for k in keys.values()})!=len(TENANTS):
            raise Unavailable()
        self._keys=MappingProxyType(dict(keys))

    def __repr__(self):
        return "<ProcessDocumentSigner redacted>"

    def issue(self,r,now,deadline):
        _review(r)
        k=self._keys[r.tenant]
        p=proof(invoke("sign",{"review":asdict(r),"key_version":k.version,"key":k.key.hex(),"issued":now,"deadline":deadline}))
        if p.key_version!=k.version:
            raise Unavailable()
        return validate_issued(p,r,now,deadline)


class ProcessDocumentService:
    def __init__(self,bins,socket,purpose,credentials):
        if purpose not in ("execute","read") or set(credentials)!=TENANTS:
            raise Unavailable()
        if any(type(k) is not str or not TOKEN.fullmatch(k) for k in credentials.values()) or len(set(credentials.values()))!=len(TENANTS):
            raise Unavailable()
        self._bins=str(bins)
        self._socket=str(socket)
        self._purpose=purpose
        self._credentials=MappingProxyType(dict(credentials))

    def __repr__(self):
        return "<ProcessDocumentService redacted>"

    def _connection(self,tenant):
        if type(tenant) is not str or tenant not in TENANTS:
            raise Unavailable()
        return {"bins":self._bins,"socket":self._socket,"password":self._credentials[tenant]}

    def submit(self,p):
        if self._purpose!="execute" or type(p) is not DocumentProof:
            raise Unavailable()
        p=proof(asdict(p))
        reply=exact(invoke("execute",{"proof":asdict(p),"connection":self._connection(p.review.tenant)}),("result",))["result"]
        if type(reply) is not str or reply not in ("committed","replay","denied"):
            raise Unavailable()
        return reply

    def read_receipt(self,tenant,identifier):
        if self._purpose!="read" or type(identifier) is not str or not INTENT.fullmatch(identifier):
            raise Unavailable()
        result=exact(invoke("read",{"tenant":tenant,"intent":identifier,"connection":self._connection(tenant)}),("receipt",))["receipt"]
        return None if result is None else receipt_from_data(result,tenant,identifier)


def worker():
    if len(sys.argv)!=2 or sys.argv[1] not in MODES:
        raise Unavailable()
    req=unpack(sys.stdin.buffer.read(LIMIT+1))
    result={"sign":sign_request,"execute":execute_request,"read":read_request}[sys.argv[1]](req)
    sys.stdout.buffer.write(pack(result))


if __name__=="__main__":
    try:
        worker()
    except Exception:
        print("IND33D1 worker unavailable",file=sys.stderr)
        sys.exit(1)
