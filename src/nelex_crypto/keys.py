"""Identity and key material for Nelex Hybrid.

Every party holds three independent keypairs, all generated from vetted
standard primitives:

* ``signing_key`` — secp256k1 private key, used only for ECDSA signatures
  (identity authentication). Same curve family as Bitcoin.
* ``ecdh_key``    — a *separate* secp256k1 private key, used only for ECDH.
  Key separation is deliberate: a signing key must never be reused for key
  exchange.
* ``kem_*``       — ML-KEM-1024 keypair (NIST FIPS 203), the post-quantum
  layer. Public key 1568 bytes, secret key 3168 bytes, shared secret 32 bytes.

The fingerprint is BLAKE2b-256 of ``"NELEX-HYBRID-v1|identity|"`` followed by
the compressed secp256k1 signing public key. It is the short identity used in
transcripts and in AEAD associated data — never a raw public key, so the two
are never confused.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pqcrypto.kem import ml_kem_1024

DOMAIN = b"NELEX-HYBRID-v1"


def _compressed_pubkey(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )


@dataclass
class PublicBundle:
    """Everything a peer needs to start a session with you (public only)."""

    name: str
    signing_public_key: bytes  # compressed secp256k1 point, 33 bytes
    ecdh_public_key: bytes  # compressed secp256k1 point, 33 bytes
    kem_public_key: bytes  # ML-KEM-1024 public key, 1568 bytes

    @property
    def fingerprint(self) -> bytes:
        return hashlib.blake2b(
            DOMAIN + b"|identity|" + self.signing_public_key, digest_size=32
        ).digest()


@dataclass
class Identity:
    """A party's full private identity. Keep the secret fields secret."""

    name: str
    signing_key: ec.EllipticCurvePrivateKey = field(repr=False)
    ecdh_key: ec.EllipticCurvePrivateKey = field(repr=False)
    kem_public_key: bytes = field(repr=False)
    kem_secret_key: bytes = field(repr=False)

    @classmethod
    def generate(cls, name: str) -> "Identity":
        signing_key = ec.generate_private_key(ec.SECP256K1())
        ecdh_key = ec.generate_private_key(ec.SECP256K1())
        kem_public_key, kem_secret_key = ml_kem_1024.keygen()
        return cls(
            name=name,
            signing_key=signing_key,
            ecdh_key=ecdh_key,
            kem_public_key=kem_public_key,
            kem_secret_key=kem_secret_key,
        )

    @property
    def public_bundle(self) -> PublicBundle:
        return PublicBundle(
            name=self.name,
            signing_public_key=_compressed_pubkey(self.signing_key),
            ecdh_public_key=_compressed_pubkey(self.ecdh_key),
            kem_public_key=self.kem_public_key,
        )

    @property
    def fingerprint(self) -> bytes:
        return self.public_bundle.fingerprint

    def signing_public_bytes(self) -> bytes:
        return _compressed_pubkey(self.signing_key)

    def ecdh_public_bytes(self) -> bytes:
        return _compressed_pubkey(self.ecdh_key)
