"""
MockMapAdapter: in-memory simulation of proxy ip_rules_map for test-mode integration.
When add_ip_rule(ip, ACTION_DROP) is called, updates an in-memory dict.
Used by L1 test harness when root/XDP is not available.
"""

from __future__ import annotations

import struct
import socket
import time
from typing import Dict, Tuple

# Mirror proxy constants
ACTION_PASS = 0
ACTION_DROP = 1


class _RuleObj:
    """Minimal struct so ip_rules_map[key].action works like real controller."""
    __slots__ = ("action", "last_seen")

    def __init__(self, action: int, last_seen: float) -> None:
        self.action = action
        self.last_seen = last_seen


class MockMapAdapter:
    """Simulates ip_rules_map: IP (int key) -> (action, added_ts)."""

    def __init__(self) -> None:
        self._map: Dict[int, Tuple[int, float]] = {}
        self._lock = __import__("threading").Lock()

    def add_ip_rule(self, ip: str, action: int) -> bool:
        try:
            ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
            with self._lock:
                self._map[ip_int] = (action, time.perf_counter())
            return True
        except Exception:
            return False

    def remove_ip_rule(self, ip: str) -> bool:
        try:
            ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
            with self._lock:
                self._map.pop(ip_int, None)
            return True
        except Exception:
            return False

    def contains(self, ip: str, action: int | None = None) -> bool:
        try:
            ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
            with self._lock:
                entry = self._map.get(ip_int)
            if entry is None:
                return False
            if action is not None:
                return entry[0] == action
            return True
        except Exception:
            return False

    def get_added_ts(self, ip: str) -> float | None:
        """Return perf_counter() when IP was added, or None."""
        try:
            ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
            with self._lock:
                entry = self._map.get(ip_int)
            return entry[1] if entry else None
        except Exception:
            return None

    def clear(self) -> None:
        with self._lock:
            self._map.clear()

    def __getitem__(self, key) -> _RuleObj:
        """Support controller.ip_rules_map[key].action in tests."""
        with self._lock:
            entry = self._map.get(key if isinstance(key, int) else getattr(key, "value", key))
        if entry is None:
            raise KeyError(key)
        return _RuleObj(entry[0], entry[1])
