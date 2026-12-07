# Nelex Hybrid — Criptografia híbrida pós-quântica de ponta a ponta (protótipo de estudo)

> ⚠️ **AVISO — LEIA ANTES DE USAR**
>
> Isto é um **protótipo de estudo**. **NÃO** é criptografia pronta para produção,
> **NÃO** foi auditado por especialistas, **NÃO** passou por revisão por pares e
> **NÃO** é uma cifra nova. Ele **não deve ser usado para proteger segredos reais**
> sem uma auditoria independente. Qualquer cifra nova, por mais inteligente que
> pareça, só vira confiável depois de anos de análise e ataques por especialistas.
>
> ⚠️ **WARNING — READ BEFORE USE**
>
> This is a **study prototype**. It is **NOT** production-ready cryptography,
> **NOT** audited, **NOT** peer-reviewed and **NOT** a new cipher. It **must not
> be used to protect real secrets** without an independent audit.

## O que é / What it is

Uma demonstração funcional de criptografia de ponta a ponta (E2E) **híbrida**:
ela parte da criptografia do Bitcoin (curva elíptica **secp256k1**) e fica mais
forte por **composição** — combinando camadas testadas, sem inventar nenhuma
primitiva nova e sem enfraquecer nenhuma primitiva existente.

A functional end-to-end (E2E) **hybrid** encryption demo: it builds on
Bitcoin's cryptography (the **secp256k1** elliptic curve) and becomes stronger
through **composition** — combining vetted layers, without inventing any new
primitive and without weakening any existing one.

## Diagrama do fluxo híbrido / Hybrid flow diagram

![Fluxo híbrido — Alice e Bob, handshake, HKDF e canal AEAD](docs/hybrid-flow.svg)

> Versão PNG do mesmo diagrama: [`docs/hybrid-flow.png`](docs/hybrid-flow.png).
> Explicação passo a passo, com o diferencial e os limites honestos:
> [`docs/architecture.md`](docs/architecture.md).

## Como funciona / How it works

```
Alice                                    Bob
  │                                        │
  │  1. handshake: chave efêmera ECDH       │
  │     (secp256k1) + encapsulamento        │
  │     ML-KEM-1024 + assinatura ECDSA      │
  │     do transcript ────────────────────> │
  │                                        │  2. verifica assinatura,
  │                                        │     decapsula e deriva as
  │                                        │     mesmas chaves de sessão
  │  3. mensagem: assina (ECDSA) + cifra   │
  │     XChaCha20-Poly1305 ───────────────> │  4. decifra e verifica
  │                                        │     a assinatura
  │  <────────────── resposta cifrada ────── │
```

## Primitivas e parâmetros exatos / Exact primitives and parameters

| Camada / Layer | Primitiva / Primitive | Parâmetros / Parameters |
|---|---|---|
| Identidade e assinatura | ECDSA sobre secp256k1 (mesma curva do Bitcoin), SHA-256 | Chaves de assinatura e de ECDH **separadas** (nunca reutilizar a mesma chave) |
| Troca de chaves (clássica) | ECDH efêmero sobre secp256k1 | Chave efêmera nova a cada sessão |
| Troca de chaves (pós-quântica) | **ML-KEM-1024** (NIST FIPS 203, via `pqcrypto`/PQClean) | pk 1568 B, ct 1568 B, segredo 32 B |
| Ligação da sessão | SHA3-512 do transcript com separador de domínio `NELEX-HYBRID-v1` | Liga identidades, chave efêmera e ciphertext KEM |
| Derivação de chaves | HKDF-SHA256, salt = hash do transcript, IKM = segredo ECDH \|\| segredo KEM | `info` distinto por direção: `NELEX-HYBRID-v1\|session\|alice->bob` e o inverso |
| Cifra da mensagem | **XChaCha20-Poly1305** AEAD (libsodium, via PyNaCl) | Nonce aleatório de 24 bytes por mensagem; chave de 32 bytes |
| Dados associados (AAD) | Fingerprints BLAKE2b-256 das identidades + hash do transcript + nº de sequência | Impede transplantar um ciphertext para outra sessão ou posição |
| Anti-replay | Nº de sequência estritamente crescente + registro de nonces vistos | Reenvio da mesma mensagem é rejeitado |

### Por que isso é "mais forte" que só secp256k1?

Porque a chave de sessão deriva de **dois** segredos concatenados
(`ECDH || KEM`). Um atacante precisa quebrar **as duas** camadas — a curva
elíptica **e** o reticulado do ML-KEM — para recuperar a chave. Quebrar só
uma não basta. Se um dia um computador quântico quebrar a secp256k1, a camada
pós-quântica continua segurando (e vice-versa).

### O que é "diferenciado" aqui (e o que NÃO é)

Diferenciado, dentro de limites seguros: a **composição** — o híbrido
triplo (assinatura + ECDH + KEM), o transcript com separador de domínio
`NELEX-HYBRID-v1`, o HKDF com `info` distinto por direção, o AAD que liga
identidades + transcript + sequência, e o anti-replay por sequência + nonce.

**NÃO** foi inventado: nenhum parâmetro de curva customizado, nenhum número
de rodadas customizado, nenhuma cifra nova. Mudar parâmetros de uma primitiva
testada seria justamente o que a tornaria insegura.

## Estrutura / Structure

```
nelex-crypto/
├── README.md
├── CONTRIBUTING.md
├── LICENSE (MIT)
├── Makefile
├── pyproject.toml
├── requirements.txt
├── .github/workflows/ci.yml   # testes no GitHub Actions (Python 3.10–3.13)
├── docs/
│   ├── architecture.md        # explicação passo a passo do protocolo
│   ├── hybrid-flow.svg        # diagrama do fluxo híbrido
│   └── hybrid-flow.png        # mesmo diagrama em PNG
├── src/nelex_crypto/
│   ├── __init__.py      # exports públicos
│   ├── keys.py          # identidades: secp256k1 (assinatura + ECDH) e ML-KEM-1024
│   ├── session.py       # handshake híbrido + derivação HKDF
│   ├── message.py       # canal XChaCha20-Poly1305 + anti-replay
│   ├── signing.py       # ECDSA assinar/verificar
│   └── demo.py          # demonstração Alice -> Bob
└── tests/
    └── test_nelex_crypto.py
```

## Instalação / Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

Requer Python 3.10+. Bibliotecas: `cryptography` (secp256k1 + HKDF),
`pqcrypto` (ML-KEM-1024, implementação PQClean do FIPS 203) e `PyNaCl`
(XChaCha20-Poly1305 via libsodium).

## Uso / Usage

```bash
# Demonstração Alice -> Bob
python -m nelex_crypto.demo
# ou: make demo

# Testes
python -m pytest -v
# ou: make test
```

Detalhes do protocolo, diagrama e limites: [`docs/architecture.md`](docs/architecture.md).
Quer contribuir? Leia [`CONTRIBUTING.md`](CONTRIBUTING.md).

```python
from nelex_crypto import Identity, SecureChannel, accept, initiate
from nelex_crypto.signing import sign_message, verify_message

alice = Identity.generate("alice")
bob = Identity.generate("bob")

handshake, alice_keys = initiate(alice, bob.public_bundle)
bob_keys = accept(bob, handshake, alice.public_bundle)

alice_ch, bob_ch = SecureChannel(alice_keys), SecureChannel(bob_keys)
envelope = alice_ch.encrypt(b"Olá, Bob!")
print(bob_ch.decrypt(envelope))  # b'Olá, Bob!'
```

## Testes / Tests

11 testes, todos com chaves aleatórias novas a cada execução:

- handshake deriva chaves idênticas nos dois lados
- ida e volta nos dois sentidos (inclui 5 mensagens seguidas)
- ciphertext adulterado é rejeitado
- assinatura do handshake adulterada é rejeitada
- assinatura de mensagem adulterada é rejeitada
- destinatário errado não consegue decifrar
- mensagem repetida (replay) é rejeitada
- nonce repetido é rejeitado
- mesmo texto cifra diferente a cada vez (nonce aleatório)
- duas sessões têm chaves diferentes
- serialização do envelope (bytes) faz ida e volta

## Modelo de ameaça (honesto) / Threat model (honest)

**Resiste a:** atacante clássico que intercepta e adultera mensagens;
atacante que tenta replay; atacante que tenta se passar por Alice ou Bob sem
as chaves privadas; atacante quântico futuro contra *uma* das camadas de
troca de chaves (a outra camada continua segurando).

**NÃO protege contra / NÃO provado:** comprometimento das chaves privadas
de longo prazo (as chaves do respondedor são estáticas — **sem forward
secrecy**; um projeto de produção usaria chaves efêmeras dos dois lados e
um ratchet, como o Double Ratchet do Signal); falhas de implementação nas
bibliotecas usadas; ataques de canal lateral; erros de uso (ex.: reutilizar
nonces fora deste código, vazar chaves). Nada aqui foi revisado por
criptógrafos independentes.

## Licença / License

MIT — veja o código e use por sua conta e risco, lembrando o aviso acima.
