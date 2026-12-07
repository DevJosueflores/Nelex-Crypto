"""Alice -> Bob round-trip demo for Nelex Hybrid.

Run:  python -m nelex_crypto.demo

Flow:
  1. Alice and Bob generate identities (secp256k1 signing + ECDH, ML-KEM-1024).
  2. Alice initiates a hybrid session (ephemeral ECDH + ML-KEM-1024 encaps),
     signs the transcript, and sends the handshake to Bob.
  3. Bob verifies the signature, decapsulates, and derives the same keys.
  4. Alice signs her message (ECDSA/secp256k1), encrypts the
     message + signature with XChaCha20-Poly1305, and sends it.
  5. Bob decrypts, verifies Alice's signature, and replies the same way.

All output is printed so the demo can be inspected step by step.
"""

from __future__ import annotations

from .keys import Identity
from .message import SecureChannel
from .session import accept, initiate
from .signing import sign_message, verify_message


def main() -> None:
    print("=== Nelex Hybrid — demonstração Alice -> Bob ===\n")

    alice = Identity.generate("alice")
    bob = Identity.generate("bob")
    print("1. Identidades geradas (secp256k1 + ML-KEM-1024)")
    print(f"   Alice fingerprint: {alice.fingerprint.hex()[:32]}...")
    print(f"   Bob   fingerprint: {bob.fingerprint.hex()[:32]}...")

    handshake, alice_keys = initiate(alice, bob.public_bundle)
    print("\n2. Alice iniciou a sessão híbrida:")
    print(f"   chave efêmera ECDH (secp256k1): {handshake.ephemeral_public_key.hex()[:32]}...")
    print(f"   ciphertext ML-KEM-1024: {len(handshake.kem_ciphertext)} bytes")
    print(f"   assinatura ECDSA do transcript: {len(handshake.signature)} bytes (DER)")

    bob_keys = accept(bob, handshake, alice.public_bundle)
    print("\n3. Bob verificou a assinatura e aceitou a sessão.")
    print(f"   chaves de sessão idênticas: {alice_keys.send_key == bob_keys.receive_key}")
    print(f"   transcript hash (SHA3-512): {alice_keys.transcript_hash.hex()[:32]}...")

    alice_channel = SecureChannel(alice_keys)
    bob_channel = SecureChannel(bob_keys)

    message = "Olá, Bob! Esta mensagem viajou cifrada em duas camadas.".encode()
    signature = sign_message(alice, message)
    envelope = alice_channel.encrypt(message + b"\n--assinatura--\n" + signature)
    print(f"\n4. Alice assinou e cifrou a mensagem ({len(envelope.ciphertext)} bytes, seq {envelope.sequence}).")

    decrypted = bob_channel.decrypt(envelope)
    received, _, received_sig = decrypted.partition(b"\n--assinatura--\n")
    print(f"   Bob decifrou: {received.decode()}")
    print(f"   assinatura ECDSA válida: {verify_message(alice.public_bundle, received, received_sig)}")

    reply = "Olá, Alice! Recebido e verificado. Canal seguro.".encode()
    reply_envelope = bob_channel.encrypt(reply)
    print(f"\n5. Bob respondeu ({len(reply_envelope.ciphertext)} bytes, seq {reply_envelope.sequence}).")
    print(f"   Alice decifrou: {alice_channel.decrypt(reply_envelope).decode()}")

    print("\n=== Demonstração concluída: ida e volta autenticadas e cifradas. ===")
    print("Lembrete: isto é um protótipo de estudo, não criptografia pronta para produção.")


if __name__ == "__main__":
    main()
