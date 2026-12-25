from collections import deque
from threading import Lock
from time import monotonic

class RequestLimiter:
    def __init__(self, limit=60, window=60, clock=monotonic):
        self.limit = limit
        self.window = window
        self.clock = clock
        self.events = deque()
        self.lock = Lock()

    def allow(self):
        with self.lock:
            now = self.clock()
            while self.events and self.events[0] <= now - self.window:
                self.events.popleft()
            if len(self.events) >= self.limit:
                return False
            self.events.append(now)
            return True
