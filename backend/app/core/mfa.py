"""RFC 6238 / RFC 4226 TOTP MFA and encrypted secret storage helpers.

Uses Python standard library HMAC/SHA-1 + cryptography.Fernet keyed from the
application secret so admin 2FA requires no external pyotp dependency and
never stores plaintext TOTP shared secrets in MongoDB.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Optional
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken

from app.core.security import _resolve_secret_key


def _fernet_for_mfa() -> Fernet:
    key_material = hashlib.sha256(f"mfa-secret:{_resolve_secret_key()}".encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(key_material))


def encrypt_mfa_secret(secret: str) -> str:
    return _fernet_for_mfa().encrypt(secret.encode("utf-8")).decode("utf-8")


def decrypt_mfa_secret(token: Optional[str]) -> Optional[str]:
    if not token:
        return None
    try:
        return _fernet_for_mfa().decrypt(token.encode("utf-8")).decode("utf-8")
    except (InvalidToken, Exception):
        return None


def generate_totp_secret(length_bytes: int = 20) -> str:
    """Generate a cryptographically random Base32 TOTP secret without padding."""
    raw = secrets.token_bytes(length_bytes)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def compute_totp(
    secret: str,
    for_time: Optional[int] = None,
    interval: int = 30,
    digits: int = 6,
) -> str:
    """Compute RFC 6238 6-digit TOTP code for a Base32 secret."""
    normalized = secret.strip().upper().replace(" ", "")
    padding = "=" * ((8 - len(normalized) % 8) % 8)
    key = base64.b32decode(normalized + padding, casefold=True)

    timestamp = int(time.time() if for_time is None else for_time)
    counter = timestamp // interval
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def verify_totp(
    secret: str,
    code: Optional[str],
    window: int = 1,
    for_time: Optional[int] = None,
    interval: int = 30,
) -> bool:
    """Verify a submitted 6-digit TOTP code with +/- window step clock-skew tolerance."""
    if not secret or not code:
        return False
    candidate = str(code).strip().replace(" ", "")
    if not candidate.isdigit() or len(candidate) != 6:
        return False

    base_ts = int(time.time() if for_time is None else for_time)
    for offset_steps in range(-window, window + 1):
        expected = compute_totp(secret, for_time=base_ts + (offset_steps * interval), interval=interval)
        if hmac.compare_digest(candidate, expected):
            return True
    return False


def build_otpauth_uri(
    secret: str,
    account_name: str,
    issuer: str = "SaaS Security Monitor",
) -> str:
    label = quote(f"{issuer}:{account_name}", safe=":")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
