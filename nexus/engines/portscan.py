"""Port & service intelligence, step 1: TCP connect scanning (no root needed)."""
from __future__ import annotations

import asyncio
from typing import Callable, Dict, List, Optional

from ..models import PortResult
from .net import RateLimiter, tcp_probe


async def scan_ports(host: str, ports: List[int], timeout: float = 1.5, retries: int = 1,
                     concurrency: int = 300, limiter: Optional[RateLimiter] = None,
                     sem: Optional[asyncio.Semaphore] = None,
                     progress: Optional[Callable[[int], None]] = None,
                     report_closed: bool = False) -> List[PortResult]:
    """Scan `ports` on `host`. Retries only ambiguous (filtered/no-response) results, which
    is what makes repeated scans of the same target agree (reproducibility)."""
    sem = sem or asyncio.Semaphore(concurrency)
    limiter = limiter or RateLimiter(0)

    async def one(port: int) -> PortResult:
        async with sem:
            state, reason, rtt = "filtered", "no-response", None
            for attempt in range(retries + 1):
                await limiter.wait()
                state, reason, rtt = await tcp_probe(host, port, timeout * (1 + 0.5 * attempt))
                if state != "filtered" or reason == "unreachable":
                    break
            if progress:
                progress(1)
            return PortResult(port, "tcp", state, reason, round(rtt, 2) if rtt is not None else None)

    results = await asyncio.gather(*(one(p) for p in ports))
    results.sort(key=lambda r: r.port)
    if report_closed:
        return results
    # Keep open ports, plus a summary-friendly sample of closed/filtered only if few ports requested
    return [r for r in results if r.state == "open"] if len(ports) > 1000 else results


def summarize(results: List[PortResult]) -> Dict[str, int]:
    out = {"open": 0, "closed": 0, "filtered": 0}
    for r in results:
        out[r.state] = out.get(r.state, 0) + 1
    return out
