"""TLS certificate & protocol analysis (no root, stdlib ssl + cryptography for X.509)."""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import ssl
from datetime import datetime, timezone
from typing import Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from ..models import Certificate

VERSIONS = {
    "TLSv1.0": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}
LOCAL_UNSUPPORTED_MARKERS = ("NO_PROTOCOLS_AVAILABLE", "UNSUPPORTED_PROTOCOL", "no protocols available",
                             "NO_CIPHERS_AVAILABLE", "UNKNOWN_PROTOCOL")


def _ctx(verify: bool, minv=None, maxv=None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if verify:
        ctx.load_default_certs()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    if minv is not None:
        ctx.minimum_version = minv
    if maxv is not None:
        ctx.maximum_version = maxv
    return ctx


def _name(n: x509.Name) -> str:
    cn = n.get_attributes_for_oid(NameOID.COMMON_NAME)
    o = n.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    parts = []
    if cn:
        parts.append("CN=" + cn[0].value)
    if o:
        parts.append("O=" + o[0].value)
    return ", ".join(parts) or n.rfc4514_string()


def hostname_matches(cert: x509.Certificate, host: str) -> bool:
    host = host.lower().rstrip(".")
    names, ips = [], []
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        names = [d.lower() for d in san.get_values_for_type(x509.DNSName)]
        ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        names = [cn[0].value.lower()] if cn else []
    try:
        ipaddress.ip_address(host)
        return host in ips
    except ValueError:
        pass
    for n in names:
        if n == host:
            return True
        if n.startswith("*.") and host.count(".") == n.count(".") and host.endswith(n[1:]):
            return True
    return False


def parse_certificate(der: bytes, port: int, host: str, check_host: bool = True) -> Certificate:
    c = x509.load_der_x509_certificate(der)
    nb = getattr(c, "not_valid_before_utc", None) or c.not_valid_before.replace(tzinfo=timezone.utc)
    na = getattr(c, "not_valid_after_utc", None) or c.not_valid_after.replace(tzinfo=timezone.utc)
    pk = c.public_key()
    if isinstance(pk, rsa.RSAPublicKey):
        kt, kb = "RSA", pk.key_size
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        kt, kb = "EC-" + pk.curve.name, pk.key_size
    elif isinstance(pk, dsa.DSAPublicKey):
        kt, kb = "DSA", pk.key_size
    elif isinstance(pk, ed25519.Ed25519PublicKey):
        kt, kb = "Ed25519", 256
    elif isinstance(pk, ed448.Ed448PublicKey):
        kt, kb = "Ed448", 448
    else:
        kt, kb = type(pk).__name__, 0
    try:
        san = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        sans = sorted([str(x) for x in san.get_values_for_type(x509.DNSName)] +
                      [str(x) for x in san.get_values_for_type(x509.IPAddress)])
    except x509.ExtensionNotFound:
        sans = []
    try:
        sig = c.signature_hash_algorithm.name if c.signature_hash_algorithm else c.signature_algorithm_oid._name
    except Exception:
        sig = "unknown"
    days = (na - datetime.now(timezone.utc)).days
    return Certificate(
        port=port, subject=_name(c.subject), issuer=_name(c.issuer), sans=sans,
        not_before=nb.strftime("%Y-%m-%dT%H:%M:%SZ"), not_after=na.strftime("%Y-%m-%dT%H:%M:%SZ"),
        days_left=days, serial=format(c.serial_number, "x"), sig_algorithm=sig, key_type=kt, key_bits=kb,
        self_signed=(c.issuer == c.subject), chain_valid=False, chain_error="",
        hostname_match=hostname_matches(c, host) if check_host else None,
        sha256=hashlib.sha256(der).hexdigest(),
    )


async def _handshake(host: str, port: int, ctx: ssl.SSLContext, sni: Optional[str], timeout: float):
    r, w = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ctx, server_hostname=sni or host,
                                ssl_handshake_timeout=timeout), timeout + 1)
    return r, w


async def probe_protocol(host: str, port: int, name: str, sni: Optional[str], timeout: float) -> str:
    v = VERSIONS[name]
    try:
        ctx = _ctx(False, v, v)
    except (ValueError, ssl.SSLError):
        return "untestable"
    try:
        r, w = await _handshake(host, port, ctx, sni, timeout)
        w.close()
        return "supported"
    except ssl.SSLError as e:
        msg = str(e)
        if any(m in msg for m in LOCAL_UNSUPPORTED_MARKERS):
            return "untestable"
        return "not-supported"
    except (asyncio.TimeoutError, OSError):
        return "not-supported"


async def analyze_tls(host: str, port: int, sni: Optional[str] = None, timeout: float = 4.0) -> Optional[Certificate]:
    """Return a Certificate record (with protocol matrix) or None when the port does not speak TLS."""
    sni = sni or (None if _is_ip(host) else host)
    try:
        r, w = await _handshake(host, port, _ctx(False), sni, timeout)
    except (ssl.SSLError, asyncio.TimeoutError, OSError):
        return None
    try:
        so = w.get_extra_info("ssl_object")
        der = so.getpeercert(binary_form=True)
        proto = so.version() or ""
        cipher = (so.cipher() or ("", "", 0))[0]
    finally:
        w.close()
    if not der:
        return None
    check_name = sni or host
    cert = parse_certificate(der, port, check_name)
    cert.negotiated_protocol, cert.negotiated_cipher = proto, cipher
    # trust-chain check against the system store (separate verifying handshake)
    try:
        r2, w2 = await _handshake(host, port, _ctx(True), sni or host, timeout)
        w2.close()
        cert.chain_valid = True
    except ssl.SSLCertVerificationError as e:
        cert.chain_error = (e.verify_message or str(e))[:200]
    except (ssl.SSLError, asyncio.TimeoutError, OSError) as e:
        cert.chain_error = f"handshake failed: {type(e).__name__}"
    protos = await asyncio.gather(*(probe_protocol(host, port, n, sni, timeout) for n in VERSIONS))
    cert.protocols = dict(zip(VERSIONS, protos))
    return cert


def _is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False
