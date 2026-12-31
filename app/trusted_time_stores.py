"""Opt-in integration of signed time; existing pilot class interfaces unchanged."""
from app.identity import Unavailable
from app.provider_policy import ProviderPolicyStore
from app.quality_review import QualityReviewStore
from app.trusted_clock import TrustedClock

class _TrustedTime:
    def __init__(self,*args,trusted_clock,**kw):
        if "clock" in kw or type(trusted_clock) is not TrustedClock:
            raise Unavailable()
        self._trusted_clock=trusted_clock
        super().__init__(*args,clock=trusted_clock,**kw)

    def _now(self):
        return self._trusted_clock()

class TrustedProviderPolicyStore(_TrustedTime,ProviderPolicyStore):
    """Same database schema, mandatory authenticated-time adapter."""
class TrustedQualityReviewStore(_TrustedTime,QualityReviewStore):
    """Same database schema, mandatory authenticated-time adapter."""
