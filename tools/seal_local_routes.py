"""Seal one local SYN443 route document for an independently confirmed recipient.

The caller supplies the displayed SPKI and already serialized bytes in memory.
The recipient is authenticated by the operator's fingerprint comparison. The
file grants no permission to activate routes and carries no sender signature.
"""
import base64
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_RAW_BYTES = 262_144
_MAGIC = b"SYN443R1"
MAX_BLOB_BYTES = len(_MAGIC) + 384 + 12 + MAX_RAW_BYTES + 16


def _recipient(text: str) -> tuple[rsa.RSAPublicKey, bytes]:
    if not isinstance(text, str) or not 1 <= len(text) <= 600:
        raise ValueError
    der = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    if base64.urlsafe_b64encode(der).rstrip(b"=").decode("ascii") != text:
        raise ValueError
    key = serialization.load_der_public_key(der)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 3072 or key.public_numbers().e != 65537:
        raise ValueError
    if key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != der:
        raise ValueError
    return key, der


def recipient_fingerprint(public_key: str) -> str:
    """Digest of the exact DER bytes displayed on the receiving device."""
    import hashlib
    _, der = _recipient(public_key)
    return hashlib.sha256(der).hexdigest()


def seal(public_key: str, raw: bytes) -> bytes:
    """Return a versioned binary envelope, preserving the original JSON bytes."""
    try:
        if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_RAW_BYTES:
            raise ValueError
        recipient, spki = _recipient(public_key)
        material = AESGCM.generate_key(bit_length=256)
        wrapped = recipient.encrypt(material, padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        nonce = os.urandom(12)
        header = _MAGIC + wrapped + nonce
        return header + AESGCM(material).encrypt(nonce, raw, header + spki)
    except Exception:
        # Drop parser/provider exceptions before raising the public error.
        pass
    raise ValueError("invalid_local_route_envelope")
