"""Shared async networking helpers: rate limiter, connect with classification."""
from __future__ import annotations

import asyncio
import errno
import time
from typing import Optional, Tuple


class RateLimiter:
    """Simple token-bucket limiter (operations per second). rate<=0 disables it."""

    def __init__(self, rate: float = 0.0):
        self.rate = rate
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        if self.rate <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            if self._next < now:
                self._next = now
            delay = self._next - now
            self._next += 1.0 / self.rate
        if delay > 0:
            await asyncio.sleep(delay)


UNREACHABLE = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.ENETDOWN, getattr(errno, "EHOSTDOWN", -1)}


async def tcp_probe(host: str, port: int, timeout: float) -> Tuple[str, str, Optional[float]]:
    """One TCP connect attempt. Returns (state, reason, rtt_ms).

    open     connect() succeeded
    closed   RST received (ECONNREFUSED) -> the host is alive, the port is closed
    filtered no answer within timeout, or ICMP unreachable
    """
    t0 = time.monotonic()
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except asyncio.TimeoutError:
        return "filtered", "no-response", None
    except ConnectionRefusedError:
        return "closed", "conn-refused", (time.monotonic() - t0) * 1000
    except OSError as e:
        if e.errno in UNREACHABLE:
            return "filtered", "unreachable", None
        if e.errno == errno.EMFILE:
            raise
        return "filtered", f"error-{e.errno}", None
    rtt = (time.monotonic() - t0) * 1000
    w.close()
    try:
        await w.wait_closed()
    except Exception:
        pass
    return "open", "connect-ok", rtt
