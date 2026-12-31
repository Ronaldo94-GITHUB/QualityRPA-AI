"""Signed-time contract rehearsal. No real UTC authority or network service."""
import json
import secrets
from dataclasses import dataclass
from cryptography.exceptions import InvalidSignature

DOMAIN="QualityRPA/IND34-C3-B17D/time-sample/v1"
MAX_RTT_MS=2000
MAX_UNCERTAINTY_MS=1000
MAX_AGE_MS=60000
MAX_WALL_DRIFT_MS=3000
MAX_UTC_MS=9_999_999_999_000

class Denied(Exception):
    pass

def nonnegative(x):
    return type(x) is int and x>=0

def payload(nonce, utc_ms, uncertainty_ms):
    if (type(nonce) is not str or len(nonce)!=64
            or any(ch not in "0123456789abcdef" for ch in nonce)
            or not nonnegative(utc_ms) or not 1<=utc_ms<=MAX_UTC_MS
            or not nonnegative(uncertainty_ms) or uncertainty_ms>MAX_UNCERTAINTY_MS):
        raise Denied()
    return json.dumps([DOMAIN,nonce,utc_ms,uncertainty_ms],separators=(",",":")).encode("ascii")

@dataclass(frozen=True)
class Challenge:
    nonce:str
    sent_mono_ms:int

@dataclass(frozen=True)
class Anchor:
    utc_ms:int
    received_mono_ms:int
    uncertainty_ms:int

class TimeGuard:
    """Sequential local verifier. Pin a trusted time-source public key."""
    def __init__(self, public_key):
        self.public_key=public_key
        self.pending=None
        self.anchor=None
        self.last_mono=None
        self.frozen=False

    def _monotonic(self, mono):
        if self.frozen or not nonnegative(mono) or (self.last_mono is not None and mono<self.last_mono):
            self.frozen=True
            raise Denied()
        self.last_mono=mono

    def challenge(self, sent_mono_ms):
        self._monotonic(sent_mono_ms)
        if self.pending is not None:
            raise Denied()
        self.pending=Challenge(secrets.token_hex(32),sent_mono_ms)
        return self.pending

    def accept(self, sample, received_mono_ms):
        self._monotonic(received_mono_ms)
        pending=self.pending
        self.pending=None  # challenge is single-use even if validation fails
        try:
            if pending is None or type(sample) is not dict or set(sample)!={"nonce","utc_ms","uncertainty_ms","signature"}:
                raise Denied()
            if sample["nonce"]!=pending.nonce:
                raise Denied()
            rtt=received_mono_ms-pending.sent_mono_ms
            if not 0<=rtt<=MAX_RTT_MS:
                raise Denied()
            data=payload(sample["nonce"],sample["utc_ms"],sample["uncertainty_ms"])
            signature=sample["signature"]
            if type(signature) is not bytes or len(signature)!=64:
                raise Denied()
            self.public_key.verify(signature,data)
            # We use a deliberately conservative interval: at receipt, source
            # time may have advanced by up to RTT. Preserve the entire bound.
            uncertainty=sample["uncertainty_ms"]+rtt
            new=Anchor(sample["utc_ms"],received_mono_ms,uncertainty)
            if self.anchor is not None:
                elapsed=received_mono_ms-self.anchor.received_mono_ms
                prior=self.anchor.utc_ms+elapsed
                # Require overlap of the prior extrapolated interval and new.
                # A new sample cannot move the lower time bound backwards.
                if new.utc_ms-new.uncertainty_ms<prior-self.anchor.uncertainty_ms or new.utc_ms<self.anchor.utc_ms:
                    raise Denied()
                if new.utc_ms-new.uncertainty_ms>prior+self.anchor.uncertainty_ms:
                    raise Denied()
            self.anchor=new
            return new
        except (InvalidSignature, TypeError, ValueError, KeyError, Denied):
            self.anchor=None  # no use of stale time after a rejected refresh
            self.frozen=True  # explicit ceremony/new instance required
            raise Denied() from None

    def now_bounds(self, mono_ms, wall_ms):
        self._monotonic(mono_ms)
        if self.anchor is None or not nonnegative(wall_ms):
            raise Denied()
        elapsed=mono_ms-self.anchor.received_mono_ms
        if elapsed>MAX_AGE_MS:
            self.anchor=None
            self.frozen=True
            raise Denied()
        center=self.anchor.utc_ms+elapsed
        uncertainty=self.anchor.uncertainty_ms
        if abs(wall_ms-center)>MAX_WALL_DRIFT_MS+uncertainty:
            self.anchor=None
            self.frozen=True
            raise Denied()
        return center-uncertainty,center+uncertainty

    def permitted_window(self, mono_ms, wall_ms, starts_ms, expires_ms):
        if not nonnegative(starts_ms) or not nonnegative(expires_ms) or starts_ms>=expires_ms:
            raise Denied()
        lo,hi=self.now_bounds(mono_ms,wall_ms)
        if lo<starts_ms or hi>=expires_ms:
            raise Denied()
        return True
