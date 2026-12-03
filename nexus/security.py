"""Security primitives, stdlib only: scrypt password hashing, HS256 JWT, TOTP (RFC 6238), API keys."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from typing import Any, Dict, Optional


# ---------------------------------------------------------------- passwords
def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except Exception:
        return False


def password_problems(pw: str) -> list[str]:
    out = []
    if len(pw) < 12:
        out.append("at least 12 characters")
    if pw.lower() == pw or pw.upper() == pw:
        out.append("mixed upper and lower case")
    if not any(c.isdigit() for c in pw):
        out.append("at least one digit")
    if pw.lower() in {"password1234", "123456789012", "qwertyuiopas"}:
        out.append("not a common password")
    return out


# ---------------------------------------------------------------- JWT (HS256)
def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class TokenError(Exception):
    pass


def jwt_encode(claims: Dict[str, Any], secret: str) -> str:
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    sig = hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{_b64(sig)}"


def jwt_decode(token: str, secret: str, now: Optional[float] = None) -> Dict[str, Any]:
    try:
        head_s, body_s, sig_s = token.split(".")
        head = json.loads(_unb64(head_s))
        if head.get("alg") != "HS256":          # never accept "none" or other algorithms
            raise TokenError("unsupported algorithm")
        calc = hmac.new(secret.encode(), f"{head_s}.{body_s}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(calc, _unb64(sig_s)):
            raise TokenError("bad signature")
        claims = json.loads(_unb64(body_s))
    except TokenError:
        raise
    except Exception:
        raise TokenError("malformed token")
    if claims.get("exp", 0) < (now if now is not None else time.time()):
        raise TokenError("token expired")
    return claims


# ---------------------------------------------------------------- TOTP
def totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def totp_code(secret: str, at: Optional[float] = None, step: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((at if at is not None else time.time()) // step)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    n = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(n).zfill(digits)


def totp_verify(secret: str, code: str, at: Optional[float] = None, window: int = 1) -> bool:
    t = at if at is not None else time.time()
    code = (code or "").strip()
    return any(hmac.compare_digest(totp_code(secret, t + 30 * w), code) for w in range(-window, window + 1))


def totp_uri(secret: str, user: str, issuer: str = "NEXUS Recon") -> str:
    return f"otpauth://totp/{issuer}:{user}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"


# ---------------------------------------------------------------- API keys
def new_api_key() -> "tuple[str, str, str]":
    """-> (plaintext shown once, prefix, sha256 hash stored)."""
    raw = "nxk_" + secrets.token_urlsafe(32)
    return raw, raw[:11], hash_api_key(raw)


def hash_api_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()
