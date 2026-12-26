"""Offline service-auth pilot for the synthetic loss contract; no HTTP routes."""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import hashlib
import hmac
import re
import secrets
from threading import Lock
import time
from uuid import uuid4

from app.inna_loss_contract import EVENT_PATTERN, decode_request, estimate_loss

METHOD = "POST"
PATH = "/internal/v1/industrial-loss/estimate"  # Proposed, not a live endpoint.
AUDIENCE = "synthetic-inna-loss-consumer"
SCOPE = "industrial-loss:estimate"
WINDOW_SECONDS = 60
MAX_BODY = 8192
KEY_ID = r"synthetic-[a-z0-9-]{1,32}"
TENANT_ID = r"synthetic-tenant-[a-z0-9-]{1,20}"
MAX_EPOCH = 2**53 - 1
FIELDS = {"key_id", "timestamp", "nonce", "signature"}


class AuthRejected(ValueError):
    def __init__(self):
        super().__init__("Service authentication rejected")


def _match(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _epoch(value):
    return type(value) is int and 0 <= value <= MAX_EPOCH


@dataclass(frozen=True)
class SyntheticCredential:
    key_id: str
    secret: bytes = field(repr=False)
    tenant: str
    scope: str
    not_before: int
    expires_at: int
    revoked: bool = False

    def __post_init__(self):
        if (not _match(KEY_ID, self.key_id)
                or type(self.secret) is not bytes or len(self.secret) != 32
                or not _match(TENANT_ID, self.tenant)
                or not _match(r"[a-z-]{1,32}:[a-z-]{1,32}", self.scope)
                or not _epoch(self.not_before) or not _epoch(self.expires_at)
                or self.expires_at <= self.not_before
                or type(self.revoked) is not bool):
            raise AuthRejected()


def _validate_envelope(envelope):
    if (type(envelope) is not dict or set(envelope) != FIELDS
            or not _match(KEY_ID, envelope["key_id"])
            or not _epoch(envelope["timestamp"])
            or not _match(EVENT_PATTERN, envelope["nonce"])
            or not _match(r"[0-9a-f]{64}", envelope["signature"])):
        raise AuthRejected()


def _signed_bytes(body, key_id, timestamp, nonce, tenant, scope):
    # Every interpolated field is bounded and has an ASCII allowlist.
    return "\n".join(("qualityrpa-service-auth.v1", "qualityrpa", AUDIENCE, METHOD, PATH,
                      key_id, tenant, scope, str(timestamp), nonce,
                      hashlib.sha256(body).hexdigest())).encode("ascii")


def sign_fixture(body, credential, timestamp, nonce):
    """Sign exact fixture bytes using an ephemeral synthetic key."""
    if (type(credential) is not SyntheticCredential or type(body) is not bytes
            or len(body) > MAX_BODY or not _epoch(timestamp)
            or not _match(EVENT_PATTERN, nonce)):
        raise AuthRejected()
    signature = hmac.new(credential.secret, _signed_bytes(
        body, credential.key_id, timestamp, nonce, credential.tenant,
        credential.scope), hashlib.sha256).hexdigest()
    return {"key_id": credential.key_id, "timestamp": timestamp,
            "nonce": nonce, "signature": signature}


class ReplayGuard(ABC):
    """Trusted receiver-side nonce admission dependency."""

    @abstractmethod
    def claim(self, key_id, nonce, now, valid_until):
        raise NotImplementedError


class ReplayWindow(ReplayGuard):
    """Bounded, atomic, process-local nonce tracking; not durable replay protection."""

    def __init__(self, capacity=4096):
        if type(capacity) is not int or not 1 <= capacity <= 4096:
            raise AuthRejected()
        self._capacity = capacity
        self._entries = {}
        self._high_water = -1
        self._lock = Lock()

    def claim(self, key_id, nonce, now, valid_until):
        if (not _match(KEY_ID, key_id) or not _match(EVENT_PATTERN, nonce)
                or not _epoch(now) or not _epoch(valid_until) or valid_until < now):
            raise AuthRejected()
        with self._lock:
            # Wall-clock regression must not reopen a previously expired nonce.
            if now < self._high_water:
                raise AuthRejected()
            self._high_water = now
            self._entries = {k: v for k, v in self._entries.items() if v >= now}
            key = (key_id, nonce)
            if key in self._entries or len(self._entries) >= self._capacity:
                raise AuthRejected()
            self._entries[key] = valid_until


class SyntheticServiceVerifier:
    """Trusted local registry and clock; not an externally exposed auth system."""

    def __init__(self, credentials, *, clock=None, replay=None):
        entries = tuple(credentials)
        if len(entries) > 64 or any(type(c) is not SyntheticCredential for c in entries):
            raise AuthRejected()
        if (len({c.key_id for c in entries}) != len(entries)
                or len({c.secret for c in entries}) != len(entries)):
            raise AuthRejected()
        if replay is not None and not isinstance(replay, ReplayGuard):
            raise AuthRejected()
        self._credentials = {c.key_id: c for c in entries}
        self._clock = clock if clock is not None else lambda: int(time.time())
        self._replay = replay if replay is not None else ReplayWindow()

    def authenticate(self, body, envelope, *, expected_tenant, method, path):
        # expected_tenant must originate from trusted receiver context, not a header.
        if (type(body) is not bytes or len(body) > MAX_BODY
                or method != METHOD or path != PATH
                or not _match(TENANT_ID, expected_tenant)):
            raise AuthRejected()
        if type(envelope) is not dict:
            raise AuthRejected()
        envelope = dict(envelope)
        _validate_envelope(envelope)
        now = self._clock()
        issued = envelope["timestamp"]
        if not _epoch(now) or abs(now - issued) > WINDOW_SECONDS:
            raise AuthRejected()
        credential = self._credentials.get(envelope["key_id"])
        if (credential is None or credential.revoked or credential.scope != SCOPE
                or credential.tenant != expected_tenant
                or not credential.not_before <= issued < credential.expires_at
                or not credential.not_before <= now < credential.expires_at):
            raise AuthRejected()
        expected = hmac.new(credential.secret, _signed_bytes(
            body, credential.key_id, issued, envelope["nonce"], credential.tenant,
            credential.scope), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, envelope["signature"]):
            raise AuthRejected()
        # Claim after verification, before any processing. Invalid later payloads
        # consume the nonce intentionally. Retries need a new nonce and later
        # durable event-level idempotency (not implemented here).
        self._replay.claim(credential.key_id, envelope["nonce"], now,
                           issued + WINDOW_SECONDS)
        return credential.tenant

    def verify_and_estimate(self, body, envelope, *, expected_tenant, method=METHOD, path=PATH):
        self.authenticate(body, envelope, expected_tenant=expected_tenant, method=method, path=path)
        return estimate_loss(decode_request(body))


def main():
    from pathlib import Path
    fixture = Path(__file__).resolve().parents[1] / "integrations" / "inna" / "example.synthetic.json"
    with fixture.open("rb") as stream:
        body = stream.read(MAX_BODY + 1)
    now = int(time.time())
    credential = SyntheticCredential("synthetic-demo", secrets.token_bytes(32),
                                     "synthetic-tenant-a", SCOPE, now - 1, now + 300)
    verifier = SyntheticServiceVerifier([credential], clock=lambda: now)
    signed = sign_fixture(body, credential, now, str(uuid4()))
    result = verifier.verify_and_estimate(body, signed, expected_tenant=credential.tenant)
    if (result["estimated_total_cost_cents"] != 27000
            or result["action_authorized"] is not False):
        raise RuntimeError("Unexpected synthetic result")
    try:
        verifier.verify_and_estimate(body, signed, expected_tenant=credential.tenant)
    except AuthRejected:
        print("SYNTHETIC_SERVICE_AUTH=PASS")
        print("REPLAY_REJECTED=PASS")
    else:
        raise RuntimeError("Replay must be rejected")
    print("KEY_SCOPE=EPHEMERAL_SYNTHETIC")
    print("REPLAY_SCOPE=IN_MEMORY_SINGLE_PROCESS")
    print("INNA_RUNTIME=NOT_CONNECTED")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    main()
