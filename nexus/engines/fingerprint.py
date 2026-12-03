"""Service fingerprinting with explicit confidence.

Method ladder (highest confidence first):
  banner-match  the service announced itself and a signature matched
  probe-match   we sent a harmless protocol probe and the reply matched a signature
  port-guess    only the well-known port number suggests the service (LOW confidence)
"""
from __future__ import annotations

import asyncio
import re
import ssl

from ..models import Evidence, Service
from ..ports import HTTP_PORTS, TLS_PORTS, service_name

BANNER_WAIT = 0.8
MAX_READ = 4096

HTTP_PROBE = b"GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: NEXUS-Recon/0.1 (+authorized-scan)\r\nAccept: */*\r\n\r\n"
REDIS_PROBE = b"*1\r\n$4\r\nPING\r\n"
MEMCACHED_PROBE = b"version\r\n"
PG_SSL_PROBE = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"
GENERIC_PROBE = b"\r\n"

# (regex, service name, product template, version template, flags)
SIGS: list[tuple[re.Pattern, str, str, str]] = [
    (re.compile(rb"^SSH-(\d\.\d+)-OpenSSH_([\w.]+)", re.IGNORECASE), "ssh", "OpenSSH", r"\2"),
    (re.compile(rb"^SSH-(\d\.\d+)-dropbear_([\w.]+)", re.IGNORECASE), "ssh", "Dropbear", r"\2"),
    (re.compile(rb"^SSH-(\d\.\d+)-(\S+)", re.IGNORECASE), "ssh", r"\2", ""),
    (re.compile(rb"^220[ -].*vsFTPd ([\d.]+)", re.IGNORECASE | re.DOTALL), "ftp", "vsftpd", r"\1"),
    (re.compile(rb"^220[ -].*ProFTPD ([\w.]+)", re.IGNORECASE | re.DOTALL), "ftp", "ProFTPD", r"\1"),
    (re.compile(rb"^220[ -].*Pure-FTPd", re.IGNORECASE | re.DOTALL), "ftp", "Pure-FTPd", ""),
    (re.compile(rb"^220[ -].*FileZilla Server(?: version)? ?([\w.]*)", re.IGNORECASE | re.DOTALL), "ftp", "FileZilla Server", r"\1"),
    (re.compile(rb"^220[ -].*Microsoft FTP", re.IGNORECASE | re.DOTALL), "ftp", "Microsoft FTP", ""),
    (re.compile(rb"^220[ -].*\bFTP\b", re.IGNORECASE | re.DOTALL), "ftp", "", ""),
    (re.compile(rb"^220[ -].*Postfix", re.IGNORECASE | re.DOTALL), "smtp", "Postfix", ""),
    (re.compile(rb"^220[ -].*Exim ([\d.]+)", re.IGNORECASE | re.DOTALL), "smtp", "Exim", r"\1"),
    (re.compile(rb"^220[ -].*Sendmail(?: ([\d.]+))?", re.IGNORECASE | re.DOTALL), "smtp", "Sendmail", r"\1"),
    (re.compile(rb"^220[ -].*\bE?SMTP\b", re.IGNORECASE | re.DOTALL), "smtp", "", ""),
    (re.compile(rb"^\+OK.*Dovecot", re.IGNORECASE | re.DOTALL), "pop3", "Dovecot", ""),
    (re.compile(rb"^\+OK", re.IGNORECASE), "pop3", "", ""),
    (re.compile(rb"^\* OK.*Dovecot", re.IGNORECASE | re.DOTALL), "imap", "Dovecot", ""),
    (re.compile(rb"^\* OK.*IMAP", re.IGNORECASE | re.DOTALL), "imap", "", ""),
    (re.compile(rb"^RFB (\d{3}\.\d{3})"), "vnc", "VNC (RFB)", r"\1"),
    (re.compile(rb"^VERSION ([\d.]+)\r\n"), "memcached", "memcached", r"\1"),
    (re.compile(rb"^\+PONG\r\n"), "redis", "Redis", ""),
    (re.compile(rb"^-(?:NOAUTH|DENIED|ERR operation not permitted|WRONGPASS)"), "redis", "Redis", ""),
    (re.compile(rb"^\xff[\xfb-\xfe]"), "telnet", "", ""),
    (re.compile(rb"^@RSYNCD: ([\d.]+)"), "rsync", "rsync", r"\1"),
    (re.compile(rb"^AMQP"), "amqp", "AMQP", ""),
    (re.compile(rb"^\x15\x03[\x00-\x04]"), "tls-alert", "", ""),
]
HTTP_RE = re.compile(rb"^HTTP/(\d\.\d) (\d{3})")
SERVER_RE = re.compile(rb"^server:[ \t]*(.+?)\r?$", re.IGNORECASE | re.MULTILINE)
SERVER_PARSE = re.compile(r"^([A-Za-z][\w .\-]*?)(?:/([\w.\-]+))?(?:\s|\(|$)")


def _clean(b: bytes, n: int = 300) -> str:
    return b[:n].decode("latin-1").replace("\x00", ".").encode("ascii", "replace").decode()


def parse_mysql_handshake(data: bytes) -> tuple[str, str] | None:
    # 3-byte length, 1 seq, then protocol version 0x0a, server version NUL-terminated
    if len(data) > 6 and data[4] == 10 and data[3] == 0:
        ver = data[5:].split(b"\x00", 1)[0].decode("latin-1")
        if re.match(r"^[\d.]+", ver):
            prod = "MariaDB" if "mariadb" in ver.lower() else "MySQL"
            return prod, re.match(r"^[\d.]+", ver).group(0)
    if len(data) > 6 and data[4] == 0xFF and b"not allowed to connect" in data.lower():
        return "MySQL", ""
    return None


def match_banner(data: bytes) -> tuple[str, str, str] | None:
    """Return (service, product, version) or None."""
    if not data:
        return None
    m = HTTP_RE.match(data)
    if m:
        prod, ver = "", ""
        sm = SERVER_RE.search(data[:2048])
        if sm:
            txt = sm.group(1).decode("latin-1").strip()
            pm = SERVER_PARSE.match(txt)
            if pm:
                prod, ver = pm.group(1).strip(), pm.group(2) or ""
        return "http", prod, ver
    my = parse_mysql_handshake(data)
    if my:
        return "mysql", my[0], my[1]
    for rx, name, prod, ver in SIGS:
        mm = rx.match(data)
        if mm:
            def sub(t, m=mm):
                return m.expand(t.encode()).decode("latin-1") if t else ""
            return name, sub(prod), sub(ver)
    return None


async def _read(reader: asyncio.StreamReader, wait: float) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(MAX_READ), wait)
    except (asyncio.TimeoutError, ConnectionError, OSError, ssl.SSLError):
        return b""


async def _open(host: str, port: int, timeout: float, use_tls: bool = False, sni: str | None = None):
    ctx = None
    if use_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass  # nosec B110 - best-effort close; failure is harmless
    return await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ctx, server_hostname=(sni or host) if use_tls else None), timeout)


async def _exchange(host, port, payload: bytes | None, timeout, use_tls=False, sni=None,
                    wait: float = BANNER_WAIT) -> bytes:
    try:
        r, w = await _open(host, port, timeout, use_tls, sni)
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        return b""
    try:
        if payload:
            w.write(payload)
            await w.drain()
        return await _read(r, wait)
    except (ConnectionError, OSError, ssl.SSLError):
        return b""
    finally:
        w.close()
        try:
            await asyncio.wait_for(w.wait_closed(), 1)
        except Exception:
            pass  # nosec B110 - best-effort close; failure is harmless


async def fingerprint_port(host: str, port: int, timeout: float = 2.0, active: bool = False,
                           sni: str | None = None) -> Service:
    hint = service_name(port)
    host_hdr = (sni or host).encode()
    http_probe = HTTP_PROBE % host_hdr

    # 1. passive banner
    data = await _exchange(host, port, None, timeout)
    method = "banner-match"
    use_tls = False
    match = match_banner(data)

    # 2. protocol probes (each a fresh connection), ordered by the port hint
    if not match:
        method = "probe-match"
        probes: list[tuple[bytes, bool]] = []
        if port in TLS_PORTS:
            probes.append((http_probe, True))
        if port in HTTP_PORTS or hint in ("http-alt", "http-proxy"):
            probes.append((http_probe, False))
        if hint == "postgresql":
            probes.append((PG_SSL_PROBE, False))
        probes += [(http_probe, False), (REDIS_PROBE, False), (MEMCACHED_PROBE, False), (GENERIC_PROBE, False)]
        if port not in TLS_PORTS:
            probes.append((http_probe, True))
        seen = set()
        for payload, tls in probes:
            key = (payload, tls)
            if key in seen:
                continue
            seen.add(key)
            d = await _exchange(host, port, payload, timeout, use_tls=tls, sni=sni, wait=1.2)
            if payload is PG_SSL_PROBE and d[:1] in (b"S", b"N") and len(d) == 1:
                data, match, use_tls = d, ("postgresql", "PostgreSQL", ""), False
                break
            m = match_banner(d)
            if m:
                data, match, use_tls = d, m, tls
                break
            if tls and d:
                data, use_tls = d, True

    svc = Service(port=port, proto="tcp", name=hint, tls=use_tls)
    if match:
        name, prod, ver = match
        if name == "tls-alert":
            svc.tls = True
            name = hint if hint != "unknown" else "tls"
            svc.method, svc.confidence = "probe-match", "medium"
        else:
            svc.method, svc.confidence = method, "high"
            if name == "http" and svc.tls:
                name = "https"
            if name == "http" and port in TLS_PORTS:
                name = "https"
        svc.name, svc.product, svc.version = name, prod, ver
        if name in ("redis", "memcached"):
            svc.info["auth"] = "none" if data.startswith((b"+PONG", b"VERSION")) else "required"
        if name == "postgresql":
            svc.confidence = "medium"
    else:
        svc.method = "port-guess"
        svc.confidence = "low"
        if svc.tls and svc.name == "unknown":
            svc.name = "tls"
    svc.banner = _clean(data)
    if data:
        svc.evidence.append(Evidence("banner", _clean(data, 500), "fingerprint"))

    # Optional safe active check: anonymous FTP
    if active and svc.name == "ftp":
        svc.info["anonymous"] = await _ftp_anon(host, port, timeout)
    return svc


async def _ftp_anon(host: str, port: int, timeout: float) -> str:
    try:
        r, w = await _open(host, port, timeout)
        await _read(r, 1.5)
        w.write(b"USER anonymous\r\n")
        await w.drain()
        a = await _read(r, 1.5)
        if a.startswith(b"230"):
            res = "allowed"
        elif a.startswith(b"331"):
            w.write(b"PASS nexus-recon@example.invalid\r\n")
            await w.drain()
            b = await _read(r, 1.5)
            res = "allowed" if b.startswith(b"230") else "denied"
        else:
            res = "denied"
        w.write(b"QUIT\r\n")
        w.close()
        return res
    except Exception:
        return "unknown"


async def fingerprint_many(host: str, ports: list[int], timeout: float = 2.0, concurrency: int = 32,
                           active: bool = False, sni: str | None = None) -> list[Service]:
    sem = asyncio.Semaphore(concurrency)

    async def one(p):
        async with sem:
            return await fingerprint_port(host, p, timeout, active, sni)

    out = await asyncio.gather(*(one(p) for p in ports))
    return sorted(out, key=lambda s: s.port)
