"""Nelex Hybrid — end-to-end hybrid post-quantum encryption (study prototype).

Composition (all primitives vetted and standard; nothing custom invented):

* Identity / signing : ECDSA on secp256k1 (the same curve family Bitcoin uses),
  with SHA-256 (Bitcoin-style signatures).
* Key exchange       : HYBRID — ephemeral ECDH on secp256k1 AND ML-KEM-1024
  (NIST FIPS 203, module-lattice KEM). Both shared secrets feed HKDF, so
  breaking one layer alone does not break the session key.
* Transcript binding : SHA3-512 over a domain-separated transcript
  ("NELEX-HYBRID-v1") binding both identities, the ephemeral public key and
  the KEM ciphertext.
* Session keys       : HKDF-SHA256 with distinct ``info`` strings per direction.
* Message encryption : XChaCha20-Poly1305 AEAD (libsodium via PyNaCl),
  24-byte random nonce per message, AAD binding sender/receiver fingerprints,
  transcript hash and a strictly increasing sequence number (replay protection).

This is a STUDY PROTOTYPE. It is not audited, not peer-reviewed and must not
be used to protect real secrets without an independent audit.
"""

from .keys import Identity, PublicBundle
from .message import Envelope, SecureChannel
from .session import Handshake, SessionKeys, accept, initiate
from .signing import sign_message, verify_message

__all__ = [
    "Envelope",
    "Handshake",
    "Identity",
    "PublicBundle",
    "SecureChannel",
    "SessionKeys",
    "accept",
    "initiate",
    "sign_message",
    "verify_message",
]

__version__ = "0.1.0"
