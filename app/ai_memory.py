"""In-memory demo sessions; no persistent storage or user authentication."""
import secrets
import hashlib
import time
from threading import RLock

class SessionMemory:
    def __init__(self, ttl=900, capacity=64, clock=time.monotonic):
        self.ttl, self.capacity, self.clock = ttl, capacity, clock
        self.sessions = {}
        self.lock = RLock()

    def _purge(self):
        now = self.clock()
        for key in list(self.sessions):
            if self.sessions[key][0] <= now:
                del self.sessions[key]

    def _key(self, token):
        if not isinstance(token, str) or len(token) != 43:
            raise KeyError("session unavailable")
        return hashlib.sha256(token.encode()).digest()

    def create(self):
        with self.lock:
            self._purge()
            if len(self.sessions) >= self.capacity:
                raise OverflowError("session capacity reached")
            token = secrets.token_urlsafe(32)
            self.sessions[self._key(token)] = (self.clock() + self.ttl, [])
            return token

    def append(self, token, source_ids):
        # Store only curated source identifiers, never raw prompts or responses.
        from app.knowledge_base import KNOWLEDGE
        allowed = {item[0] for item in KNOWLEDGE}
        if not isinstance(source_ids, (list, tuple)) or len(source_ids) > 5 or any(not isinstance(x, str) or x not in allowed for x in source_ids):
            raise ValueError("invalid sources")
        with self.lock:
            self._purge()
            entries = self.sessions[self._key(token)][1]
            entries.append(tuple(source_ids))
            del entries[:-10]

    def read(self, token):
        with self.lock:
            self._purge()
            return list(self.sessions[self._key(token)][1])

    def delete(self, token):
        with self.lock:
            self._purge()
            return self.sessions.pop(self._key(token), None) is not None
