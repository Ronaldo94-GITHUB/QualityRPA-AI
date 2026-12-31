"""Proposed opt-in trusted clock for synthetic QualityRPA stores.
No network source, no implicit startup or fallback to host wall time.
"""
import threading
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from app.identity import Unavailable
from app.trusted_time_sample import TimeGuard

class TrustedClock:
    def __init__(self, public_key, *, monotonic_ms=None, wall_ms=None):
        if not isinstance(public_key, Ed25519PublicKey):
            raise Unavailable()
        self._guard=TimeGuard(public_key)
        self._mono=monotonic_ms if monotonic_ms is not None else lambda: time.monotonic_ns()//1_000_000
        self._wall=wall_ms if wall_ms is not None else lambda: time.time_ns()//1_000_000
        self._lock=threading.RLock()

    def _freeze(self):
        self._guard.anchor=None
        self._guard.pending=None
        self._guard.frozen=True

    def _bounds(self):
        try:
            return self._guard.now_bounds(self._mono(),self._wall())
        except Exception:
            self._freeze()
            raise Unavailable() from None

    def challenge(self):
        with self._lock:
            try:
                if self._guard.anchor is not None:
                    self._bounds() # a stale or incoherent anchor cannot be silently refreshed
                return self._guard.challenge(self._mono())
            except Exception:
                self._freeze()
                raise Unavailable() from None

    def accept(self,sample):
        with self._lock:
            try:
                if self._guard.anchor is not None:
                    self._bounds()
                self._guard.accept(sample,self._mono())
                return self._bounds()
            except Exception:
                self._freeze()
                raise Unavailable() from None

    def __call__(self):
        with self._lock:
            lo,hi=self._bounds()
            # Existing identity APIs require integer seconds; deny ambiguous
            # seconds instead of rounding an uncertain validity boundary.
            if lo<0 or lo//1000!=hi//1000:
                raise Unavailable()
            return lo//1000
