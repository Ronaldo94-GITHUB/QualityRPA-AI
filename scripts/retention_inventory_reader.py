"""Private synthetic psql reader, no database writer or administrator credentials."""
from datetime import date
import json
import os
from pathlib import Path
import subprocess
from types import MappingProxyType

from app.identity import Unavailable
from app.quality_document_retention import Policy, Revision, LIMIT, plan_retention
from app.quality_retention_review import Inventory
from scripts.ci_postgres_rls import DATABASE, TOKEN, process_env

ROLES = MappingProxyType({"DEMO-A":"qrp_retention_a","DEMO-B":"qrp_retention_b"})
MAX_PAYLOAD = 8*1024*1024
TOP = {"tenant","policy","inventory","snapshot_complete","review_authorized"}
POLICY = {"version","rejected_days","superseded_days","obsolete_days"}
ROW = {"tenant","family","revision","record","author","content_ref","created_date",
       "last_date","state","version","hold","hold_version"}


def _unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:
            raise Unavailable()
        result[k]=v
    return result


def decode_inventory(tenant, raw):
    """Validate exact contract; no caller-selected SQL, tenant or authority."""
    if type(tenant) is not str or tenant not in ROLES or type(raw) is not str or len(raw)>MAX_PAYLOAD:
        raise Unavailable()
    try:
        data=json.loads(raw,object_pairs_hook=_unique)
        if (type(data) is not dict or set(data)!=TOP or data["tenant"]!=tenant
                or data["snapshot_complete"] is not True or data["review_authorized"] is not False
                or type(data["policy"]) is not dict or set(data["policy"])!=POLICY
                or type(data["inventory"]) is not list or not 1<=len(data["inventory"])<=LIMIT):
            raise Unavailable()
        p=Policy(tenant,**data["policy"])
        revisions,versions=[],[]
        for raw_row in data["inventory"]:
            if type(raw_row) is not dict or set(raw_row)!=ROW or raw_row["tenant"]!=tenant:
                raise Unavailable()
            row=dict(raw_row)
            version=row.pop("hold_version")
            if type(version) is not int or not 0<=version<=999999999 or (version==0 and row["hold"]!="unknown"):
                raise Unavailable()
            for name in ("created_date","last_date"):
                original=row[name]
                if type(original) is not str:
                    raise Unavailable()
                converted=date.fromisoformat(original)
                if converted.isoformat()!=original:
                    raise Unavailable()
                row[name]=converted
            revisions.append(Revision(**row))
            versions.append((row["record"],version))
        # Domain invariants at maximal supported date; actual review cutoff
        # is checked again by the authenticated store against its own clock.
        plan_retention(p,date(2100,12,31),tuple(revisions),inventory_complete=True,review_authorized=False)
        return Inventory(p,tuple(revisions),tuple(versions),True)
    except Exception:
        raise Unavailable() from None


class RetentionSocketReader:
    def __init__(self,bins,socket,credentials):
        if (set(credentials)!=set(ROLES.values())
                or any(type(v) is not str or not TOKEN.fullmatch(v) for v in credentials.values())
                or len(set(credentials.values()))!=len(ROLES)):
            raise Unavailable()
        self._psql=Path(bins)/"psql"
        self._socket=Path(socket)
        if not self._socket.is_absolute() or not self._socket.is_dir():
            raise Unavailable()
        self._credentials=MappingProxyType(dict(credentials))

    def __repr__(self):
        return "<RetentionSocketReader redacted>"

    def read(self,tenant):
        if type(tenant) is not str or tenant not in ROLES:
            raise Unavailable()
        role=ROLES[tenant]
        env=process_env()
        env["PGPASSWORD"]=self._credentials[role]
        sql=("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; "
             f"SET LOCAL qualityrpa.tenant='{tenant}'; "
             "SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='2s'; "
             "SELECT session_user||':'||current_setting('transaction_read_only')||':'||current_setting('row_security'); "
             "SELECT qrp_doc33.read_versioned_retention_inventory(); COMMIT;")
        try:
            result=subprocess.run([str(self._psql),"-X","-qAt","--no-password","--set=ON_ERROR_STOP=1",
                                   "-h",str(self._socket),"-U",role,"-d",DATABASE],input=sql,text=True,
                                  env=env,capture_output=True,timeout=10,check=False)
            if result.returncode or len(result.stdout)>MAX_PAYLOAD:
                raise Unavailable()
            rows=result.stdout.strip().splitlines()
            if len(rows)!=2 or rows[0]!=role+":on:on":
                raise Unavailable()
            return decode_inventory(tenant,rows[1])
        except Exception:
            raise Unavailable() from None
