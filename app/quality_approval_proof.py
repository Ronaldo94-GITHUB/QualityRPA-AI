"""C4/D1: short-lived, tenant-bound synthetic execution proofs.

Trusted signer receives an Approval only after the identity store has verified
the accepted intent. The database transport does not receive signing keys.
Neither object is an HTTP endpoint or a production credential service.
"""
from dataclasses import dataclass
import hashlib
import hmac
import re
import time
from types import MappingProxyType
from typing import Protocol

from app.identity import Unavailable, _validate_demo
from app.quality_execution import Approval
from app.quality_review import INTENT, RECORD

DOMAIN = "QualityRPA/IND32-D1/document-approve/v1"
TENANTS = frozenset(("DEMO-A", "DEMO-B"))
HEX = re.compile(r"[a-f0-9]{64}")
VALIDITY = 20


@dataclass(frozen=True)
class Proof:
    approval: Approval
    expires: int
    mac: str


def canonical(a, expires):
    if type(a) is not Approval or type(a.tenant) is not str or a.tenant not in TENANTS:
        raise Unavailable()
    for value, pattern in ((a.record, RECORD), (a.intent, INTENT), (a.instance, INTENT), (a.tag, HEX)):
        if type(value) is not str or not pattern.fullmatch(value):
            raise Unavailable()
    for person in (a.author, a.reviewer):
        if type(person) is not str:
            raise Unavailable()
        try:
            _validate_demo(person)
        except ValueError:
            raise Unavailable() from None
    if a.author == a.reviewer or type(a.version) is not int or a.version != 1:
        raise Unavailable()
    if type(expires) is not int or not 1 <= expires <= 9_999_999_999:
        raise Unavailable()
    return "|".join((DOMAIN, a.tenant, a.record, a.intent, a.instance, a.tag, a.author,
                     a.reviewer, str(a.version), str(expires))).encode("ascii")


class Signer:
    def __init__(self, keys, *, clock=time.time):
        if set(keys) != TENANTS or any(type(k) is not bytes or len(k) != 32 for k in keys.values()):
            raise Unavailable()
        if len(set(keys.values())) != len(TENANTS):
            raise Unavailable()
        self._keys = MappingProxyType(dict(keys))
        self._clock = clock

    def __repr__(self):
        return "<SyntheticApprovalSigner redacted>"

    def issue(self, approval):
        now = self._clock()
        if type(now) not in (float, int) or not 0 < now < 9_999_999_970:
            raise Unavailable()
        expires = int(now) + VALIDITY
        data = canonical(approval, expires)
        mac = hmac.new(self._keys[approval.tenant], data, hashlib.sha256).hexdigest()
        return Proof(approval, expires, mac)


class ProofTransport(Protocol):
    def submit(self, proof: Proof) -> str: ...


class SignedApprovalWriter:
    def __init__(self, signer: Signer, transport: ProofTransport):
        self._signer = signer
        self._transport = transport

    def apply(self, approval):
        return self._transport.submit(self._signer.issue(approval))
