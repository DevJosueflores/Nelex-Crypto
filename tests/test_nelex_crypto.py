"""Tests for Nelex Hybrid.

Every test uses fresh random keys, so a passing run proves the properties
hold for arbitrary key material, not for one lucky fixture.

Run:  python -m pytest -v
"""

import pytest

from nelex_crypto.keys import Identity
from nelex_crypto.message import DecryptError, Envelope, SecureChannel
from nelex_crypto.session import Handshake, HandshakeError, accept, initiate
from nelex_crypto.signing import sign_message, verify_message


def _session_pair():
    """Return (alice, bob, alice_keys, bob_keys, alice_ch, bob_ch)."""
    alice = Identity.generate("alice")
    bob = Identity.generate("bob")
    handshake, alice_keys = initiate(alice, bob.public_bundle)
    bob_keys = accept(bob, handshake, alice.public_bundle)
    return alice, bob, alice_keys, bob_keys, SecureChannel(alice_keys), SecureChannel(bob_keys)


def test_handshake_derives_matching_keys():
    alice, bob, a_keys, b_keys, _, _ = _session_pair()
    assert a_keys.send_key == b_keys.receive_key
    assert a_keys.receive_key == b_keys.send_key
    assert a_keys.transcript_hash == b_keys.transcript_hash
    assert len(a_keys.send_key) == 32


def test_round_trip_both_directions():
    _, _, _, _, alice_ch, bob_ch = _session_pair()
    assert bob_ch.decrypt(alice_ch.encrypt(b"oi, bob")) == b"oi, bob"
    assert alice_ch.decrypt(bob_ch.encrypt(b"oi, alice")) == b"oi, alice"
    # several messages in a row keep working (sequence numbers advance)
    for i in range(5):
        assert bob_ch.decrypt(alice_ch.encrypt(f"msg {i}".encode())) == f"msg {i}".encode()


def test_tampered_ciphertext_is_rejected():
    _, _, _, _, alice_ch, bob_ch = _session_pair()
    env = alice_ch.encrypt(b"segredo")
    tampered = Envelope(
        sequence=env.sequence,
        nonce=env.nonce,
        ciphertext=bytes([env.ciphertext[0] ^ 0x01]) + env.ciphertext[1:],
    )
    with pytest.raises(DecryptError):
        bob_ch.decrypt(tampered)


def test_tampered_handshake_signature_is_rejected():
    alice = Identity.generate("alice")
    bob = Identity.generate("bob")
    handshake, _ = initiate(alice, bob.public_bundle)
    bad_sig = bytes([handshake.signature[0] ^ 0x01]) + handshake.signature[1:]
    bad = Handshake(
        initiator_name=handshake.initiator_name,
        ephemeral_public_key=handshake.ephemeral_public_key,
        kem_ciphertext=handshake.kem_ciphertext,
        signature=bad_sig,
    )
    with pytest.raises(HandshakeError):
        accept(bob, bad, alice.public_bundle)


def test_tampered_message_signature_is_rejected():
    alice, _, _, _, _, _ = _session_pair()
    message = b"mensagem assinada"
    signature = sign_message(alice, message)
    assert verify_message(alice.public_bundle, message, signature) is True
    bad_sig = bytes([signature[0] ^ 0xFF]) + signature[1:]
    assert verify_message(alice.public_bundle, message, bad_sig) is False
    assert verify_message(alice.public_bundle, b"outra mensagem", signature) is False


def test_wrong_recipient_cannot_decrypt():
    alice = Identity.generate("alice")
    bob = Identity.generate("bob")
    eve = Identity.generate("eve")
    handshake, alice_keys = initiate(alice, bob.public_bundle)
    bob_keys = accept(bob, handshake, alice.public_bundle)
    # Eve tries to accept the same handshake with her own keys.
    with pytest.raises(HandshakeError):
        accept(eve, handshake, alice.public_bundle)
    # Eve builds a channel from Bob's keys? She cannot: she never had them.
    # Even if she replays the envelope into her own (unrelated) channel,
    # the keys differ and authentication fails.
    alice_ch = SecureChannel(alice_keys)
    env = alice_ch.encrypt(b"segredo para o bob")
    # Even if Eve replays the envelope into her own (unrelated) channel,
    # the keys differ and authentication fails.
    _, eve_keys2 = initiate(alice, eve.public_bundle)
    eve_ch = SecureChannel(eve_keys2)
    with pytest.raises(DecryptError):
        eve_ch.decrypt(env)
    # And Bob can still decrypt it.
    assert SecureChannel(bob_keys).decrypt(env) == b"segredo para o bob"


def test_replayed_message_is_rejected():
    _, _, _, _, alice_ch, bob_ch = _session_pair()
    env = alice_ch.encrypt(b"nao repita isso")
    assert bob_ch.decrypt(env) == b"nao repita isso"
    with pytest.raises(DecryptError):
        bob_ch.decrypt(env)  # same envelope, second delivery


def test_replayed_nonce_is_rejected():
    _, _, _, _, alice_ch, bob_ch = _session_pair()
    env = alice_ch.encrypt(b"primeira")
    assert bob_ch.decrypt(env) == b"primeira"
    # Same nonce, new sequence number: still rejected (nonce set check).
    forged = Envelope(sequence=env.sequence + 1, nonce=env.nonce, ciphertext=env.ciphertext)
    with pytest.raises(DecryptError):
        bob_ch.decrypt(forged)


def test_same_plaintext_encrypts_differently():
    _, _, _, _, alice_ch, bob_ch = _session_pair()
    e1 = alice_ch.encrypt(b"mesmo texto")
    e2 = alice_ch.encrypt(b"mesmo texto")
    assert e1.nonce != e2.nonce
    assert e1.ciphertext != e2.ciphertext
    assert bob_ch.decrypt(e1) == b"mesmo texto"
    assert bob_ch.decrypt(e2) == b"mesmo texto"


def test_two_sessions_have_different_keys():
    alice = Identity.generate("alice")
    bob = Identity.generate("bob")
    _, keys1 = initiate(alice, bob.public_bundle)
    _, keys2 = initiate(alice, bob.public_bundle)
    assert keys1.send_key != keys2.send_key
    assert keys1.transcript_hash != keys2.transcript_hash


def test_envelope_serialization_round_trip():
    _, _, _, _, alice_ch, bob_ch = _session_pair()
    env = alice_ch.encrypt(b"vai e volta em bytes")
    raw = env.to_bytes()
    restored = Envelope.from_bytes(raw)
    assert restored == env
    assert bob_ch.decrypt(restored) == b"vai e volta em bytes"
