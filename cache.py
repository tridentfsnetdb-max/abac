"""Thread-safe LRU cache with configurable TTL for ABAC authorization decisions."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Any, Dict, Optional, Tuple, Generic, TypeVar

Result = TypeVar("Result")


class DecisionCache(Generic[Result]):
    """Thread-safe LRU cache with TTL for ABAC authorization decisions.

    Cache key: (principal, action, resource, scope) tuple. The manager uses
    scope for the workspace, context, resolved path, and scoped invocation.
    Entries expire after `ttl_seconds`. When cache size reaches `max_size`,
    the least recently used entry is evicted.
    If `ttl_seconds <= 0`, caching is disabled (all queries miss, puts are ignored).
    """

    def __init__(self, ttl_seconds: float = 2.0, max_size: int = 4096):
        """Create an empty cache with the given lifetime and capacity."""
        self.ttl = float(ttl_seconds)           # How long each cached result remains valid, in seconds.
        self.max_size = max(1, int(max_size))   # Maximum number of results to retain.
        self._cache: OrderedDict[Tuple[str, str, str, str], Tuple[Result, float]] = OrderedDict()   # LRU entries: key maps to result and insertion time.
        self._lock = threading.Lock()           # Protects cache entries and counters across threads.
        self._hits = 0                          # Number of lookups that returned a cached result.
        self._misses = 0                        # Number of lookups without a valid cached result.
        self._evictions = 0                     # Number of entries removed to make room at capacity.

    @property
    def enabled(self) -> bool:
        """Return whether caching is enabled by a positive TTL."""
        return self.ttl > 0

    def get(self, principal: str, action: str, resource: str,
            scope: str = "") -> Optional[Result]:
        """Return a matching unexpired result, or None on a cache miss."""
        if not self.enabled:
            with self._lock:
                self._misses += 1
            return None

        key = (str(principal), str(action), str(resource), scope)
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                self._misses += 1
                return None

            result, timestamp = entry
            if time.monotonic() - timestamp > self.ttl:
                del self._cache[key]
                self._misses += 1
                return None

            self._cache.move_to_end(key)
            self._hits += 1
            return result

    def put(self, principal: str, action: str, resource: str, result: Result,
            scope: str = "") -> None:
        """Store a result, evicting the least recently used entry if full."""
        if not self.enabled:
            return

        key = (str(principal), str(action), str(resource), scope)
        now = time.monotonic()
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
            else:
                if len(self._cache) >= self.max_size:
                    self._cache.popitem(last=False)
                    self._evictions += 1
            self._cache[key] = (result, now)

    def invalidate(self) -> None:
        """Clear the entire cache."""
        with self._lock:
            self._cache.clear()

    def invalidate_key(self, principal: str, action: str, resource: str,
                       scope: Optional[str] = None) -> bool:
        """Remove a resource's decisions, or one decision when scope is given."""
        prefix = (str(principal), str(action), str(resource))
        with self._lock:
            keys = ([key for key in self._cache if key[:3] == prefix]
                    if scope is None else [(*prefix, scope)])
            removed = False
            for key in keys:
                removed |= self._cache.pop(key, None) is not None
            return removed

    @property
    def stats(self) -> Dict[str, Any]:
        """Return a snapshot of cache counters and configuration."""
        with self._lock:
            total = self._hits + self._misses
            return {
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
                "hit_rate": (self._hits / total) if total > 0 else 0.0,
                "size": len(self._cache),
                "ttl": self.ttl,
                "max_size": self.max_size,
                "enabled": self.enabled,
            }

    def __len__(self) -> int:
        """Return the number of entries currently stored, including expired ones."""
        with self._lock:
            return len(self._cache)
