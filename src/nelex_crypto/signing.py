"""ECDSA message signing (secp256k1, SHA-256) for Nelex Hybrid.

This is the Bitcoin-style signature layer: the same curve and hash Bitcoin
uses for transaction signatures, applied here to authenticate plaintext
messages (sign-then-encrypt). The signature is verified *after* decryption,
so a message that fails authentication is never trusted.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .keys import Identity, PublicBundle


def sign_message(identity: Identity, message: bytes) -> bytes:
    """Sign ``message``. Returns a DER-encoded ECDSA signature."""
    return identity.signing_key.sign(message, ec.ECDSA(hashes.SHA256()))


def verify_message(sender: PublicBundle, message: bytes, signature: bytes) -> bool:
    """Return True iff ``signature`` is a valid ECDSA signature by ``sender``
    over ``message``. Never raises on a bad signature — it returns False."""
    public_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256K1(), sender.signing_public_key
    )
    try:
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        # ValueError covers malformed DER signatures (tampered first bytes).
        return False
    return True


def public_key_hex(bundle: PublicBundle) -> str:
    """Compressed secp256k1 public key as hex (Bitcoin-style display)."""
    return bundle.signing_public_key.hex()
