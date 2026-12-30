"""IND32-D3: immutable signer snapshot with explicit per-tenant key version."""
from dataclasses import dataclass, field
import hashlib
import hmac
import time
from types import MappingProxyType

from app.identity import Unavailable
from app.quality_execution import Approval
from app.quality_approval_proof import TENANTS, VALIDITY, canonical

DOMAIN = b"QualityRPA/IND32-D3/document-approve/v1"


@dataclass(frozen=True)
class KeyVersion:
    version: int
    key: bytes = field(repr=False)


@dataclass(frozen=True)
class VersionedProof:
    approval: Approval
    version: int
    expires: int
    mac: str = field(repr=False)


def versioned_payload(approval, version, expires):
    if type(version) is not int or not 1 <= version <= 999_999_999:
        raise Unavailable()
    # Reuse identical closed grammar; switch domain and append signed version.
    original=canonical(approval,expires)
    return DOMAIN+b"|"+original.split(b"|",1)[1]+b"|"+str(version).encode("ascii")


class VersionedSigner:
    def __init__(self,keys,*,clock=time.time):
        if set(keys)!=TENANTS:
            raise Unavailable()
        for value in keys.values():
            if (type(value) is not KeyVersion or type(value.version) is not int
                or not 1<=value.version<=999_999_999 or type(value.key) is not bytes or len(value.key)!=32):
                raise Unavailable()
        if len({v.key for v in keys.values()})!=len(TENANTS):
            raise Unavailable()
        self._keys=MappingProxyType(dict(keys))
        self._clock=clock

    def __repr__(self):
        return "<VersionedApprovalSigner redacted>"

    def issue(self,approval):
        now=self._clock()
        if type(now) not in (int,float) or not 0<now<9_999_999_970:
            raise Unavailable()
        if type(approval) is not Approval or type(approval.tenant) is not str or approval.tenant not in TENANTS:
            raise Unavailable()
        key=self._keys[approval.tenant]
        expires=int(now)+VALIDITY
        data=versioned_payload(approval,key.version,expires)
        return VersionedProof(approval,key.version,expires,hmac.new(key.key,data,hashlib.sha256).hexdigest())
