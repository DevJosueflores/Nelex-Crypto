"""Authenticated message channel for Nelex Hybrid.

Encryption: XChaCha20-Poly1305 AEAD (libsodium, via PyNaCl) with a fresh
random 24-byte nonce per message. The 24-byte nonce space makes accidental
nonce reuse negligible; the sequence number below makes *deliberate* replay
detectable.

Associated data (AAD) — authenticated but not encrypted — binds every
ciphertext to its exact context::

    "NELEX-HYBRID-v1" || "|message-v1|"
    || sender_fingerprint || receiver_fingerprint
    || transcript_hash (64 bytes)
    || sequence_number (8 bytes, big-endian)

So a ciphertext cannot be transplanted to another session, another pair of
identities, or another position in the conversation: the AEAD tag check fails.

Replay protection: each channel keeps a strictly increasing sequence number
(starting at 1) and a set of nonces already seen on this channel. Decryption
rejects a message whose sequence number is not greater than the last one
seen, or whose nonce was already used. The first replayed envelope is
therefore rejected even though its AEAD tag is still valid — the tag proves
it was sent by the peer, the sequence check proves it was already delivered.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

import nacl.exceptions
import nacl.secret
import nacl.utils

from .keys import DOMAIN
from .session import SessionKeys


class DecryptError(ValueError):
    """Raised when a message fails authentication, is replayed, or is out of order."""


@dataclass
class Envelope:
    """One encrypted message, as sent over the wire."""

    sequence: int  # strictly increasing per channel, starts at 1
    nonce: bytes  # 24 bytes, random per message
    ciphertext: bytes  # XChaCha20-Poly1305 ciphertext + 16-byte Poly1305 tag

    def to_bytes(self) -> bytes:
        return struct.pack(">Q", self.sequence) + self.nonce + self.ciphertext

    @classmethod
    def from_bytes(cls, data: bytes) -> "Envelope":
        if len(data) < 8 + 24 + 16:
            raise DecryptError("envelope too short")
        sequence = struct.unpack(">Q", data[:8])[0]
        return cls(sequence=sequence, nonce=data[8:32], ciphertext=data[32:])


class SecureChannel:
    """A directional authenticated channel built on established session keys.

    ``keys`` are the *local* party's session keys (send_key encrypts our
    messages, receive_key decrypts the peer's). The peer's channel holds the
    mirror image, so keys never have to be exchanged again.
    """

    def __init__(self, keys: SessionKeys) -> None:
        self._keys = keys
        self._next_sequence = 1
        self._last_seen_sequence = 0
        self._seen_nonces: set[bytes] = set()

    def _aad(self, sequence: int) -> bytes:
        # Encryption: WE are the sender of this message, always.
        return (
            DOMAIN
            + b"|message-v1|"
            + self._keys.own_fingerprint
            + self._keys.peer_fingerprint
            + self._keys.transcript_hash
            + struct.pack(">Q", sequence)
        )

    def _aad_for_decrypt(self, sequence: int) -> bytes:
        return (
            DOMAIN
            + b"|message-v1|"
            + self._keys.peer_fingerprint
            + self._keys.own_fingerprint
            + self._keys.transcript_hash
            + struct.pack(">Q", sequence)
        )

    def encrypt(self, plaintext: bytes) -> Envelope:
        sequence = self._next_sequence
        self._next_sequence += 1
        nonce = nacl.utils.random(nacl.secret.Aead.NONCE_SIZE)
        box = nacl.secret.Aead(self._keys.send_key)
        # NOTE: PyNaCl's Aead.encrypt returns nonce || ciphertext, even when
        # the nonce is given explicitly. The nonce is stored separately in
        # the Envelope, so strip the 24-byte prefix here.
        combined = box.encrypt(plaintext, aad=self._aad(sequence), nonce=nonce)
        ciphertext = combined[len(nonce):]
        return Envelope(sequence=sequence, nonce=nonce, ciphertext=ciphertext)

    def decrypt(self, envelope: Envelope) -> bytes:
        if envelope.sequence <= self._last_seen_sequence:
            raise DecryptError(
                f"replayed or out-of-order message: sequence {envelope.sequence} "
                f"<= last seen {self._last_seen_sequence}"
            )
        if envelope.nonce in self._seen_nonces:
            raise DecryptError("nonce already seen: possible replay")
        box = nacl.secret.Aead(self._keys.receive_key)
        try:
            plaintext = box.decrypt(
                envelope.ciphertext,
                aad=self._aad_for_decrypt(envelope.sequence),
                nonce=envelope.nonce,
            )
        except nacl.exceptions.CryptoError as exc:
            raise DecryptError(
                "authentication failed: ciphertext, AAD or key is wrong"
            ) from exc
        self._last_seen_sequence = envelope.sequence
        self._seen_nonces.add(envelope.nonce)
        return plaintext
