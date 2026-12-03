"""Asset discovery: which hosts in scope are alive?

Without raw sockets (no root) liveness is inferred from TCP: ANY answer, either a
SYN/ACK (open) or an RST (closed), proves the host is up. Timeouts on every probe
mean "no evidence of life" (a firewall may still be dropping), and the reason is
recorded so the user can judge. On the local L2 segment the kernel ARP cache adds
MAC + vendor evidence for free.
"""
from __future__ import annotations

import asyncio
import os
import socket
from typing import Dict, List, Optional, Tuple

from .net import RateLimiter, tcp_probe

DISCOVERY_PORTS = (80, 443, 22, 445, 3389, 53, 21, 25, 135, 139, 8080, 62078)

OUI = {
    "00:50:56": "VMware", "00:0c:29": "VMware", "08:00:27": "VirtualBox (PCS)", "52:54:00": "QEMU/KVM",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "00:1a:11": "Google", "3c:5a:b4": "Google", "f4:f5:d8": "Google",
    "ac:de:48": "Apple", "f0:18:98": "Apple", "3c:22:fb": "Apple", "a4:83:e7": "Apple",
    "00:1b:63": "Apple", "d0:03:4b": "Apple", "8c:85:90": "Apple",
    "00:16:3e": "Xen", "00:15:5d": "Microsoft Hyper-V", "d8:3a:dd": "Raspberry Pi",
    "fc:a1:83": "Amazon", "44:65:0d": "Amazon", "50:c7:bf": "TP-Link", "f4:ec:38": "TP-Link",
    "c4:e9:84": "TP-Link", "00:0c:42": "MikroTik", "6c:3b:6b": "MikroTik", "4c:5e:0c": "MikroTik",
    "e0:63:da": "Ubiquiti", "24:a4:3c": "Ubiquiti", "00:1d:7e": "Cisco-Linksys",
    "00:17:88": "Philips Hue", "18:b4:30": "Nest", "28:6c:07": "Xiaomi", "64:09:80": "Xiaomi",
    "00:26:5a": "D-Link", "c8:be:19": "D-Link", "00:e0:4c": "Realtek", "a0:f3:c1": "TP-Link",
    "bc:30:5b": "Dell", "14:18:77": "Dell", "3c:97:0e": "Intel", "00:1b:21": "Intel",
    "28:d2:44": "Lenovo", "e8:6a:64": "LCFC (Lenovo)", "9c:b6:d0": "Rivet (Dell/Intel)",
    "e0:d5:5e": "Giga-Byte", "70:85:c2": "ASRock", "2c:f0:5d": "Micro-Star (MSI)",
    "00:1e:c9": "Dell", "f8:bc:12": "Dell", "7c:5a:1c": "Apple", "2c:54:91": "Microsoft",
}


def arp_table(path: str = "/proc/net/arp") -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        with open(path) as f:
            next(f, None)
            for line in f:
                p = line.split()
                if len(p) >= 4 and p[3] != "00:00:00:00:00:00" and p[2] != "0x0":
                    out[p[0]] = p[3].lower()
    except OSError:
        pass
    return out


def vendor_for(mac: str) -> str:
    if not mac:
        return ""
    m = mac.lower()
    if int(m[:2], 16) & 0x02:
        return "randomized/private MAC"
    return OUI.get(m[:8], "")


async def reverse_dns(ip: str) -> List[str]:
    loop = asyncio.get_running_loop()
    try:
        name, _, _ = await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, ip), 2.0)
        return [name.lower()]
    except Exception:
        return []


async def probe_host(ip: str, timeout: float = 1.0, ports: Tuple[int, ...] = DISCOVERY_PORTS,
                     limiter: Optional[RateLimiter] = None) -> Tuple[bool, str]:
    limiter = limiter or RateLimiter(0)
    states = []

    async def one(p):
        await limiter.wait()
        return await tcp_probe(ip, p, timeout)

    done = await asyncio.gather(*(one(p) for p in ports))
    for (state, reason, _), p in zip(done, ports):
        states.append((state, reason, p))
    for state, reason, p in states:
        if state == "open":
            return True, f"tcp/{p} open"
    for state, reason, p in states:
        if state == "closed":
            return True, f"tcp/{p} refused (RST)"
    return False, "no response on discovery ports"


def guess_os(ttl: Optional[int]) -> str:
    if ttl is None:
        return ""
    if ttl <= 64:
        return "Linux/Unix/macOS/iOS/Android (TTL<=64, weak hint)"
    if ttl <= 128:
        return "Windows (TTL<=128, weak hint)"
    return "network device/other (TTL>128, weak hint)"


async def discover(addresses: List[str], timeout: float = 1.0, concurrency: int = 128,
                   limiter: Optional[RateLimiter] = None, trust_ips: bool = False) -> List[dict]:
    """Return one dict per address: alive, reason, mac, vendor, hostnames."""
    sem = asyncio.Semaphore(concurrency)
    arp = arp_table()

    async def one(ip: str) -> dict:
        async with sem:
            if trust_ips:
                alive, why = True, "assumed alive (--no-discovery)"
            else:
                alive, why = await probe_host(ip, timeout, limiter=limiter)
            mac = arp.get(ip, "") if alive else ""
            if not alive and ip in arp:
                alive, why, mac = True, "present in ARP cache", arp[ip]
            names = await reverse_dns(ip) if alive and not _is_name(ip) else []
            return {"address": ip, "alive": alive, "reason": why, "mac": mac,
                    "vendor": vendor_for(mac), "hostnames": names}

    res = await asyncio.gather(*(one(a) for a in addresses))
    return sorted(res, key=lambda d: _sortkey(d["address"]))


def _is_name(a: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, a)
        return False
    except OSError:
        try:
            socket.inet_pton(socket.AF_INET6, a)
            return False
        except OSError:
            return True


def _sortkey(a: str):
    try:
        return (0, socket.inet_pton(socket.AF_INET, a))
    except OSError:
        return (1, a.encode())
