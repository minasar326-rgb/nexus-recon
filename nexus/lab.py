"""Self-contained local test lab: deliberately weak services on 127.0.0.1 with KNOWN ground truth.

Used by `nexus bench` and the test suite to measure accuracy (precision/recall) and to prove
scans are reproducible. Nothing here listens on a non-loopback address.
"""
from __future__ import annotations

import asyncio
import datetime
import socket
import ssl
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def make_self_signed(cn: str = "lab.nexus.test", days: int = 365, bits: int = 2048):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1 if days > 0 else 400))
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption()))


HTTP_BODY = b"<html><head><title>Lab Admin</title></head><body>hello</body></html>"


async def _http_handler(reader, writer):
    try:
        data = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
    except Exception:
        writer.close()
        return
    line = data.split(b"\r\n", 1)[0].decode("latin-1")
    method, _, rest = line.partition(" ")
    path = rest.split(" ")[0]
    hdrs = {}
    for l in data.decode("latin-1").split("\r\n")[1:]:
        if ":" in l:
            k, v = l.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    status, extra, body = "200 OK", [], HTTP_BODY
    if method == "OPTIONS":
        extra.append("Allow: GET, HEAD, POST, OPTIONS, TRACE")
    elif method == "TRACE":
        body = data
        extra.append("Content-Type: message/http")
    elif path == "/.git/HEAD":
        body = b"ref: refs/heads/main\n"
    elif path == "/.env":
        body = b"DB_PASSWORD=hunter2hunter2\nSECRET_KEY=abcdef0123456789abcdef\n"
    elif path != "/":
        status, body = "404 Not Found", b"not found"
    if "origin" in hdrs:
        extra += [f"Access-Control-Allow-Origin: {hdrs['origin']}", "Access-Control-Allow-Credentials: true"]
    head = (f"HTTP/1.1 {status}\r\nServer: Apache/2.4.49 (Unix)\r\nX-Powered-By: PHP/5.6.40\r\n"
            "Set-Cookie: sessionid=abc123; Path=/\r\n" + "".join(e + "\r\n" for e in extra) +
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
    writer.write(head.encode() + (b"" if method == "HEAD" else body))
    try:
        await writer.drain()
    finally:
        writer.close()


def _banner_server(banner: bytes, ftp: bool = False):
    async def h(reader, writer):
        writer.write(banner)
        await writer.drain()
        if ftp:
            try:
                for _ in range(3):
                    line = await asyncio.wait_for(reader.readline(), 2)
                    if line.upper().startswith(b"USER"):
                        writer.write(b"331 Please specify the password.\r\n")
                    elif line.upper().startswith(b"PASS"):
                        writer.write(b"230 Login successful.\r\n")
                    else:
                        break
                    await writer.drain()
            except Exception:
                pass  # nosec B110 - malformed input ends the mock exchange
        writer.close()
    return h


async def _redis(reader, writer):
    try:
        data = await asyncio.wait_for(reader.read(100), 2)
        if b"PING" in data.upper():
            writer.write(b"+PONG\r\n")
            await writer.drain()
    except Exception:
        pass  # nosec B110 - best-effort close; failure is harmless
    writer.close()


class Lab:
    """async context manager. `lab.truth` maps port -> expected {state, service, product, version}."""

    def __init__(self, host: str = "127.0.0.1"):
        self.host = host
        self.servers: list[asyncio.AbstractServer] = []
        self.truth: dict[int, dict] = {}
        self.ports: dict[str, int] = {}
        self._tmp = None

    async def _start(self, name, handler, **kw):
        srv = await asyncio.start_server(handler, self.host, 0, **kw)
        port = srv.sockets[0].getsockname()[1]
        self.servers.append(srv)
        self.ports[name] = port
        return port

    async def __aenter__(self):
        t = self.truth
        p = await self._start("ssh", _banner_server(b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.10\r\n"))
        t[p] = {"state": "open", "service": "ssh", "product": "OpenSSH", "version": "7.2p2"}
        p = await self._start("ftp", _banner_server(b"220 (vsFTPd 2.3.4)\r\n", ftp=True))
        t[p] = {"state": "open", "service": "ftp", "product": "vsftpd", "version": "2.3.4"}
        p = await self._start("http", _http_handler)
        t[p] = {"state": "open", "service": "http", "product": "Apache", "version": "2.4.49"}
        cert, key = make_self_signed()
        self._tmp = tempfile.TemporaryDirectory()
        cf, kf = f"{self._tmp.name}/c.pem", f"{self._tmp.name}/k.pem"
        open(cf, "wb").write(cert)
        open(kf, "wb").write(key)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cf, kf)
        p = await self._start("https", _http_handler, ssl=ctx)
        t[p] = {"state": "open", "service": "https", "product": "Apache", "version": "2.4.49"}
        p = await self._start("redis", _redis)
        t[p] = {"state": "open", "service": "redis", "product": "Redis", "version": ""}
        # a guaranteed-closed port: bind, learn the number, release
        s = socket.socket()
        s.bind((self.host, 0))
        closed = s.getsockname()[1]
        s.close()
        self.ports["closed"] = closed
        t[closed] = {"state": "closed"}
        return self

    async def __aexit__(self, *a):
        for s in self.servers:
            s.close()
            await s.wait_closed()
        if self._tmp:
            self._tmp.cleanup()

    @property
    def port_spec(self) -> str:
        return ",".join(str(p) for p in sorted(self.truth))


def score(result_host: dict, truth: dict[int, dict]) -> dict:
    """Compare a scanned host dict with ground truth. Returns precision/recall/F1 numbers."""
    got = {p["port"]: p["state"] for p in result_host["ports"]}
    tp = sum(1 for p, t in truth.items() if t["state"] == "open" and got.get(p) == "open")
    fp = sum(1 for p, s in got.items() if s == "open" and truth.get(p, {}).get("state") != "open")
    fn = sum(1 for p, t in truth.items() if t["state"] == "open" and got.get(p) != "open")
    state_ok = sum(1 for p, t in truth.items() if got.get(p) == t["state"])
    svc = {s["port"]: s for s in result_host["services"]}
    exp = {p: t for p, t in truth.items() if t["state"] == "open"}
    svc_ok = sum(1 for p, t in exp.items() if p in svc and svc[p]["name"] == t["service"])
    ver_ok = sum(1 for p, t in exp.items() if p in svc and svc[p]["product"].lower() == t["product"].lower()
                 and svc[p]["version"] == t["version"])
    prec = tp / (tp + fp) if tp + fp else 1.0
    rec = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"port_state_accuracy": round(state_ok / len(truth), 4), "open_precision": round(prec, 4),
            "open_recall": round(rec, 4), "open_f1": round(f1, 4),
            "service_id_accuracy": round(svc_ok / len(exp), 4), "product_version_accuracy": round(ver_ok / len(exp), 4),
            "counts": {"tp": tp, "fp": fp, "fn": fn}}
