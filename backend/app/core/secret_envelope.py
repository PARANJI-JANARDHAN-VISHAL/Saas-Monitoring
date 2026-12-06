"""Versioned envelope for secrets encrypted with the existing OAuth key.

New values use ``v1:<Fernet token>``. During future key rotation, readers should
accept v1 and v2 while writers switch to v2, then re-encrypt stored values
before removing v1. The current v1 key remains the existing SECRET_KEY-derived
OAuth key; this module does not rotate or replace production credentials.
Unversioned Fernet tokens remain readable for legacy records.
"""

from app.core.security import decrypt_oauth_secret, encrypt_oauth_secret

ACTIVE_SECRET_KEY_ID = "v1"


class SecretDecryptionError(RuntimeError):
    """Safe category for a missing, tampered, unsupported, or undecryptable secret."""


def encrypt_versioned_secret(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("secret must be a non-empty string")
    return f"{ACTIVE_SECRET_KEY_ID}:{encrypt_oauth_secret(value)}"


def decrypt_versioned_secret(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise SecretDecryptionError("encrypted secret is missing")
    if ":" in value:
        key_id, ciphertext = value.split(":", 1)
        if key_id != ACTIVE_SECRET_KEY_ID:
            raise SecretDecryptionError("encrypted secret key version is unsupported")
    else:
        # Legacy OAuth Fernet values predate the v1 envelope prefix.
        ciphertext = value
    plaintext = decrypt_oauth_secret(ciphertext)
    if plaintext is None:
        raise SecretDecryptionError("encrypted secret could not be authenticated")
    return plaintext
