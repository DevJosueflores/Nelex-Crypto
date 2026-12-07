# Arquitetura — Nelex Hybrid

> ⚠️ **Protótipo de estudo.** Este documento descreve um protótipo **não
> auditado** e **não revisado por pares**. Ele não é uma cifra nova e não deve
> ser usado para proteger segredos reais sem auditoria independente.
>
> *Study prototype — not audited, not peer-reviewed, not a new cipher. Do not
> use to protect real secrets without an independent audit.*

## 0. A ideia em uma frase

Partir da criptografia do Bitcoin (curva elíptica **secp256k1**) e ficar mais
forte por **composição**: a chave de sessão só existe se **duas** camadas
independentes — uma clássica e uma pós-quântica — funcionarem juntas. Quebrar
uma só não basta.

```
chave de sessão = HKDF( segredo ECDH ‖ segredo ML-KEM-1024 )
```

## 1. As peças

| Peça | Onde está | O que é, exatamente |
|---|---|---|
| Identidade | `src/nelex_crypto/keys.py` | 3 pares de chaves independentes por pessoa: assinatura ECDSA/secp256k1, ECDH/secp256k1 (**chave separada** — nunca reutilizar a chave de assinatura para troca de chaves) e ML-KEM-1024 |
| Fingerprint | `keys.py` | BLAKE2b-256 de `"NELEX-HYBRID-v1\|identity\|"` + chave pública de assinatura comprimida (33 B). É a identidade curta usada em transcripts e AAD — nunca a chave pública crua, para as duas não se confundirem |
| Handshake | `src/nelex_crypto/session.py` | `initiate()` (Alice) e `accept()` (Bob) |
| Assinatura de mensagem | `src/nelex_crypto/signing.py` | ECDSA/secp256k1 com SHA-256, assinatura DER |
| Canal de mensagens | `src/nelex_crypto/message.py` | XChaCha20-Poly1305 AEAD + AAD + anti-replay |
| Demonstração | `src/nelex_crypto/demo.py` | Alice → Bob completo, com saída impressa passo a passo |

![Fluxo híbrido](hybrid-flow.svg)

## 2. Fase 0 — Identidades

Cada pessoa gera, uma vez:

1. **Chave de assinatura** — secp256k1, usada **só** para ECDSA. É a mesma
   curva e o mesmo esquema de assinatura do Bitcoin.
2. **Chave de ECDH** — secp256k1, uma chave **diferente**, usada **só** para
   troca de chaves. A separação é deliberada: se uma chave vazar ou for mal
   usada, a outra não cai junto.
3. **Par ML-KEM-1024** — a camada pós-quântica (NIST FIPS 203, via
   `pqcrypto`/PQClean): chave pública 1568 B, chave secreta 3168 B, segredo
   compartilhado 32 B.

O que se publica de cada pessoa é o `PublicBundle`: nome, chave pública de
assinatura comprimida (33 B), chave pública de ECDH comprimida (33 B) e chave
pública ML-KEM-1024 (1568 B). Nada de privado sai da máquina.

## 3. Fase 1 — Handshake híbrido (`initiate()`)

Alice quer falar com Bob. Ela faz três coisas, nesta ordem, e envia **uma**
mensagem:

### 3a. ECDH efêmero (camada clássica)

Alice gera uma chave secp256k1 **efêmera**, nova a cada sessão, e calcula o
segredo ECDH com a chave pública ECDH **estática** de Bob. A chave pública
efêmera (33 B, comprimida) vai no handshake.

### 3b. ML-KEM-1024 (camada pós-quântica)

Alice **encapsula** um segredo para a chave pública ML-KEM-1024 de Bob
(`ml_kem_1024.encaps`). Isso produz um ciphertext de 1568 B e um segredo
compartilhado de 32 B. Só Bob, com a chave secreta ML-KEM, consegue
decapsular.

### 3c. Transcript + assinatura (a cola do protocolo)

O transcript liga tudo o que aconteceu nesta sessão:

```
transcript = "NELEX-HYBRID-v1" ‖ "|transcript-v1|"
           ‖ fingerprint(Alice) ‖ fingerprint(Bob)
           ‖ chave pública efêmera (33 B)
           ‖ ciphertext KEM (1568 B)
```

O hash do transcript é **SHA3-512** (64 B) e Alice o assina com ECDSA
(secp256k1, SHA-256). A assinatura é feita **depois** do transcript existir,
sobre o hash dele — assim ela autentica exatamente esta sessão, com estas
identidades, esta chave efêmera e este ciphertext KEM.

O handshake enviado é: nome da iniciadora + chave pública efêmera (33 B) +
ciphertext KEM (1568 B) + assinatura ECDSA (DER).

**Por que o transcript importa:** sem ele, um atacante no meio do caminho
poderia trocar a chave efêmera ou o ciphertext KEM e as duas pontas derivariam
chaves diferentes sem perceber. Com o transcript assinado, qualquer troca muda
o hash, a assinatura deixa de validar e Bob rejeita o handshake.

## 4. Fase 2 — Bob aceita (`accept()`) e as chaves de sessão

Bob, ao receber o handshake:

1. Confere se o nome da iniciadora bate com a identidade apresentada.
2. **Verifica a assinatura ECDSA do transcript** — antes de usar qualquer
   chave. Se falhar (inclusive assinatura DER malformada), rejeita com
   `HandshakeError`.
3. Faz o ECDH com a chave efêmera de Alice, usando sua chave ECDH estática.
4. Decapsula o ML-KEM-1024 com sua chave secreta.

Depois, os dois lados derivam as **mesmas** chaves com HKDF-SHA256:

```
salt = hash do transcript (SHA3-512, 64 B)
IKM  = segredo ECDH ‖ segredo ML-KEM-1024
chave de envio    = HKDF(IKM, salt, info = "NELEX-HYBRID-v1|session|alice→bob")
chave de recepção = HKDF(IKM, salt, info = "NELEX-HYBRID-v1|session|bob→alice")
```

Cada direção tem sua **própria** chave de 32 B: a chave de envio de Alice é a
chave de recepção de Bob (espelho). O `info` distinto por direção impede que
uma chave seja usada no sentido errado. O hash do transcript como `salt`
amarra as chaves a esta sessão exata: qualquer adulteração no handshake muda
as chaves derivadas e a autenticação AEAD falha depois.

### O diferencial, em uma tabela

| | Só secp256k1 (estilo Bitcoin) | Nelex Hybrid |
|---|---|---|
| Troca de chaves | ECDH (curva elíptica) | ECDH **+** ML-KEM-1024 |
| Para recuperar a chave de sessão | Quebrar a curva elíptica | Quebrar a curva **E** o reticulado do ML-KEM |
| Computador quântico quebra a curva | Sessão comprometida | Camada ML-KEM continua segurando |
| Identidades ligadas à sessão | Não, por padrão | Sim — transcript SHA3-512 assinado |
| Chave por direção | Depende da implementação | Sim, por construção (`info` distinto) |

## 5. Fase 3 — Canal de mensagens (`SecureChannel`)

Com as chaves de sessão, cada direção usa um `SecureChannel`:

### 5a. Assinar e depois cifrar (na demonstração)

Na demo (`demo.py`), Alice assina o texto em claro com ECDSA e cifra
**texto + assinatura** juntos. Bob decifra e **só então** verifica a
assinatura. Uma mensagem que falha na autenticação nunca é confiada — e a
assinatura prova quem escreveu, não só quem tinha a chave de sessão.

### 5b. AEAD XChaCha20-Poly1305

Cada mensagem usa um **nonce aleatório de 24 B**, novo a cada mensagem, e a
chave de 32 B da direção. O dado associado (AAD) — autenticado, mas não
cifrado — é:

```
AAD = "NELEX-HYBRID-v1" ‖ "|message-v1|"
    ‖ fingerprint(remetente) ‖ fingerprint(destinatário)
    ‖ hash do transcript (64 B)
    ‖ nº de sequência (8 B, big-endian)
```

O AAD impede **transplantar** um ciphertext: para outra sessão, outro par de
identidades ou outra posição da conversa, a verificação da tag Poly1305 (16 B)
falha e a mensagem é rejeitada.

### 5c. Anti-replay

Cada canal mantém um número de sequência **estritamente crescente** (começa
em 1) e um registro de nonces já vistos. A descriptografia rejeita mensagens
com sequência menor ou igual à última vista, ou com nonce repetido — mesmo que
a tag AEAD ainda seja válida (a tag prova que foi o par quem enviou; a
sequência prova que já foi entregue).

O envelope na rede é: sequência (8 B) + nonce (24 B) + ciphertext + tag (16 B),
com `to_bytes()` / `from_bytes()` para serialização.

## 6. O que é "diferenciado" — e o que NÃO é

**Diferenciado, dentro de limites seguros** — tudo por **composição**:

- híbrido triplo: assinatura + ECDH + KEM, com as três camadas ligadas pelo
  transcript;
- transcript com separador de domínio `NELEX-HYBRID-v1`;
- HKDF com `info` distinto por direção;
- AAD completo (identidades + transcript + sequência);
- anti-replay por sequência + nonce.

**NÃO foi inventado:** nenhum parâmetro de curva customizado, nenhum número
de rodadas customizado, nenhuma cifra nova, nenhuma primitiva modificada.
Mudar parâmetros de uma primitiva testada seria justamente o que a tornaria
insegura. A força aqui vem de combinar primitivas testadas de um jeito que
exige que o atacante quebre **todas** as camadas.

## 7. Limites honestos (leia antes de confiar)

- **Não é cifra nova nem foi auditado.** Nenhuma garantia além da segurança
  das primitivas usadas. Não passou por revisão por pares nem por
  criptógrafos independentes.
- **Sem forward secrecy.** As chaves do respondedor são estáticas: se as
  chaves de longo prazo de Bob vazarem depois, sessões antigas podem ser
  decifradas. Produção exigiria chaves efêmeras dos dois lados e um ratchet
  (por exemplo, o Double Ratchet do Signal).
- **Sem proteção contra comprometimento de chaves privadas**, ataques de
  canal lateral ou erros de uso fora deste código (ex.: reutilizar nonces
  fora do `SecureChannel`, vazar chaves).
- **O handshake é de uma via:** só a iniciadora é autenticada pelo transcript
  assinado. O respondedor é autenticado indiretamente — só ele tem as chaves
  para derivar as chaves de sessão — mas não assina nada de volta.
- **A assinatura de mensagem na demo** usa um separador de texto
  (`"\n--assinatura--\n"`) para separar texto e assinatura depois de
  decifrar. Funciona para a demonstração; um formato de produção usaria um
  envelope binário com comprimentos explícitos.

## 8. Como testar você mesmo

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt && pip install -e .
make demo    # Alice → Bob, passo a passo, com saída impressa
make test    # suíte completa (11 testes)
```

Os 11 testes cobrem: handshake com chaves idênticas nos dois lados; ida e
volta nos dois sentidos; ciphertext adulterado rejeitado; assinatura do
handshake adulterada rejeitada; assinatura de mensagem adulterada rejeitada;
destinatário errado não decifra; replay rejeitado; nonce repetido rejeitado;
mesmo texto cifra diferente a cada vez; duas sessões têm chaves diferentes;
serialização do envelope faz ida e volta. Todos usam chaves aleatórias novas
a cada execução.

---

## English summary

Nelex Hybrid is a study prototype for hybrid post-quantum end-to-end
encryption. It starts from Bitcoin's cryptography (ECDSA/ECDH on secp256k1)
and strengthens it by **composition**: the session key is derived with
HKDF-SHA256 from **both** an ephemeral ECDH secret **and** an ML-KEM-1024
shared secret, salted with a SHA3-512 transcript hash bound to a domain
separator (`NELEX-HYBRID-v1`), the two fingerprints, the ephemeral key and
the KEM ciphertext, and signed with ECDSA. Messages travel over
XChaCha20-Poly1305 AEAD with per-direction keys, associated data binding
identities + transcript + sequence number, and replay protection via strictly
increasing sequence numbers and a seen-nonce set. The differential is the
composition — an attacker must break **both** the elliptic-curve layer and
the lattice layer. **Limits:** not audited, not peer-reviewed, not a new
cipher, no forward secrecy (static responder keys), no side-channel
protection. Do not use for real secrets without an independent audit.
