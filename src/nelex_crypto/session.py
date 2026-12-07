"""Hybrid session establishment for Nelex Hybrid.

Protocol (one round trip, initiator -> responder):

1. The initiator generates a fresh ephemeral secp256k1 keypair and computes
   an ECDH shared secret with the responder's *static* ECDH public key.
2. The initiator encapsulates a shared secret to the responder's ML-KEM-1024
   public key (``encaps`` -> ciphertext + 32-byte shared secret).
3. Both shared secrets are combined. The transcript that binds the session is::

       "NELEX-HYBRID-v1" || "|transcript-v1|"
       || initiator_fingerprint || responder_fingerprint
       || ephemeral_public_key (compressed, 33 bytes)
       || kem_ciphertext (1568 bytes)

   Its SHA3-512 digest is the transcript hash. The initiator signs the
   transcript hash with ECDSA/secp256k1 (SHA-256, deterministic nonce via
   RFC 6979 inside the ``cryptography`` library), so the responder can
   authenticate who started the session.
4. Session keys are derived with HKDF-SHA256::

       salt = transcript_hash (64 bytes)
       ikm  = ecdh_secret || kem_shared_secret
       info = "NELEX-HYBRID-v1|session|{sender}->{receiver}"   (send key)
       info = "NELEX-HYBRID-v1|session|{receiver}->{sender}"   (receive key)

   Each direction gets its own 32-byte key. Because ``ikm`` concatenates
   *both* shared secrets, an attacker must break BOTH the elliptic-curve
   layer and the lattice layer to recover a session key — breaking one layer
   alone is not enough. The transcript hash as HKDF salt also binds the keys
   to the exact identities, ephemeral key and KEM ciphertext of this session:
   any tampering changes the derived keys and the AEAD authentication fails.

Security notes (honest limits of this prototype):

* The responder's keys are static, so sessions are not forward-secret
  against a later compromise of the responder's long-term keys. A production
  design would use ephemeral keys on both sides and a ratchet (e.g. Signal's
  Double Ratchet). This prototype trades that for simplicity and auditability.
* The handshake signature is verified by the responder before any key is
  used, and the transcript hash is carried into every message's AEAD
  associated data, so a man-in-the-middle cannot swap identities or
  ciphertexts without detection.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_1024

from .keys import DOMAIN, Identity, PublicBundle


class HandshakeError(ValueError):
    """Raised when a handshake is malformed, unauthenticated or tampered."""


@dataclass
class Handshake:
    """The single message the initiator sends to the responder."""

    initiator_name: str
    ephemeral_public_key: bytes  # compressed secp256k1 point, 33 bytes
    kem_ciphertext: bytes  # ML-KEM-1024 ciphertext, 1568 bytes
    signature: bytes  # DER ECDSA signature over the transcript hash

    def transcript(self, initiator_fp: bytes, responder_fp: bytes) -> bytes:
        return (
            DOMAIN
            + b"|transcript-v1|"
            + initiator_fp
            + responder_fp
            + self.ephemeral_public_key
            + self.kem_ciphertext
        )

    def transcript_hash(self, initiator_fp: bytes, responder_fp: bytes) -> bytes:
        return hashlib.sha3_512(self.transcript(initiator_fp, responder_fp)).digest()


@dataclass
class SessionKeys:
    """Directional session keys. ``send_key`` encrypts our messages,
    ``receive_key`` decrypts the peer's. The peer holds the mirror image."""

    send_key: bytes  # 32 bytes
    receive_key: bytes  # 32 bytes
    transcript_hash: bytes  # 64 bytes (SHA3-512), binds the session
    own_fingerprint: bytes
    peer_fingerprint: bytes


def _derive_keys(
    ecdh_secret: bytes,
    kem_secret: bytes,
    transcript_hash: bytes,
    own_name: str,
    peer_name: str,
) -> tuple[bytes, bytes]:
    ikm = ecdh_secret + kem_secret
    send_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=transcript_hash,
        info=DOMAIN + f"|session|{own_name}->{peer_name}".encode(),
    ).derive(ikm)
    receive_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=transcript_hash,
        info=DOMAIN + f"|session|{peer_name}->{own_name}".encode(),
    ).derive(ikm)
    return send_key, receive_key


def _load_ec_public_key(compressed_bytes: bytes) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), compressed_bytes)


def initiate(initiator: Identity, responder: PublicBundle) -> tuple[Handshake, SessionKeys]:
    """Start a session. Returns the handshake to send and our session keys."""
    ephemeral = ec.generate_private_key(ec.SECP256K1())
    ephemeral_pub = ephemeral.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )
    responder_ecdh_pub = _load_ec_public_key(responder.ecdh_public_key)
    ecdh_secret = ephemeral.exchange(ec.ECDH(), responder_ecdh_pub)

    kem_ciphertext, kem_secret = ml_kem_1024.encaps(responder.kem_public_key)

    handshake = Handshake(
        initiator_name=initiator.name,
        ephemeral_public_key=ephemeral_pub,
        kem_ciphertext=kem_ciphertext,
        signature=b"",  # filled in below, after the transcript exists
    )
    thash = handshake.transcript_hash(initiator.fingerprint, responder.fingerprint)
    signature = initiator.signing_key.sign(thash, ec.ECDSA(hashes.SHA256()))
    handshake.signature = signature

    send_key, receive_key = _derive_keys(
        ecdh_secret, kem_secret, thash, initiator.name, responder.name
    )
    keys = SessionKeys(
        send_key=send_key,
        receive_key=receive_key,
        transcript_hash=thash,
        own_fingerprint=initiator.fingerprint,
        peer_fingerprint=responder.fingerprint,
    )
    return handshake, keys


def accept(
    responder: Identity, handshake: Handshake, initiator: PublicBundle
) -> SessionKeys:
    """Accept a session. Verifies the initiator's signature and derives the
    mirror-image session keys. Raises HandshakeError on any failure."""
    if handshake.initiator_name != initiator.name:
        raise HandshakeError("handshake initiator name does not match the claimed identity")
    thash = handshake.transcript_hash(initiator.fingerprint, responder.fingerprint)

    initiator_signing_pub = _load_ec_public_key(initiator.signing_public_key)
    try:
        initiator_signing_pub.verify(
            handshake.signature, thash, ec.ECDSA(hashes.SHA256())
        )
    except (InvalidSignature, ValueError) as exc:
        # ValueError covers malformed DER signatures (tampered first bytes).
        raise HandshakeError("handshake signature verification failed") from exc

    ephemeral_pub = _load_ec_public_key(handshake.ephemeral_public_key)
    ecdh_secret = responder.ecdh_key.exchange(ec.ECDH(), ephemeral_pub)

    try:
        kem_secret = ml_kem_1024.decaps(responder.kem_secret_key, handshake.kem_ciphertext)
    except Exception as exc:  # malformed KEM ciphertext
        raise HandshakeError("ML-KEM decapsulation failed") from exc

    send_key, receive_key = _derive_keys(
        ecdh_secret, kem_secret, thash, responder.name, initiator.name
    )
    return SessionKeys(
        send_key=send_key,
        receive_key=receive_key,
        transcript_hash=thash,
        own_fingerprint=responder.fingerprint,
        peer_fingerprint=initiator.fingerprint,
    )
