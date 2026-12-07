# Contributing to Nelex Hybrid

Thanks for your interest! This is a **study prototype** in hybrid
post-quantum cryptography — contributions that improve correctness, tests,
documentation and clarity are welcome. Contributions that add new,
unreviewed cryptographic primitives are **not** accepted: every primitive
used here must already be vetted and standard (see the rules below).

> ⚠️ **Security disclaimer:** this project is NOT production-ready
> cryptography, NOT audited and NOT peer-reviewed. Do not use it to protect
> real secrets. If you find a security problem, please open an issue —
> do not try to "fix" it by inventing a new cipher or tweaking primitive
> parameters.

## Quickstart (under 5 minutes)

```bash
git clone https://github.com/DevJosueflores/nelex-crypto.git
cd nelex-crypto
make install   # creates .venv and installs the package + test deps
make demo      # Alice -> Bob end-to-end demo
make test      # full test suite (11 tests)
```

Requirements: Python 3.10+ and `pip`. No compiler, no system libraries
beyond what `pip` pulls in (`cryptography`, `pqcrypto`, `PyNaCl` are
wheels on all supported platforms).

Manual install, if you prefer not to use `make`:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
python -m nelex_crypto.demo
python -m pytest -v
```

## Ground rules for changes

1. **No new primitives.** Do not add a custom cipher, a custom curve, a
   custom number of rounds or custom KEM parameters. Differentiation in
   this project lives in *composition* (which vetted layers are combined,
   and how they are bound together), never in the internals of a primitive.
2. **Key separation stays.** Signing keys are never reused for ECDH, and
   session keys are never reused across directions or sessions.
3. **Every change needs a test.** New behaviour, new rejection cases and
   new edge cases must come with tests in `tests/test_nelex_crypto.py`
   using fresh random keys on every run (never hard-coded keys, never
   hard-coded ciphertexts — see the existing tests for the pattern).
4. **Verify, don't assert.** If you touch the handshake or the channel,
   re-run the demo and the full suite, and quote the real results in your
   PR description (test counts, Python version, platform).
5. **Docs follow code.** If a behaviour changes, update `README.md` and
   `docs/architecture.md` (and `docs/hybrid-flow.svg` if the flow changes)
   in the same PR.
6. **Keep the disclaimer.** Do not remove or weaken the security
   disclaimers in the README, the architecture doc or the code docstrings.

## Project layout

```
nelex-crypto/
├── Makefile                  # install / test / demo / check
├── README.md                 # overview, quickstart, primitives, threat model
├── docs/
│   ├── architecture.md       # detailed protocol description (PT + EN)
│   └── hybrid-flow.svg       # visual diagram of the hybrid flow
├── src/nelex_crypto/
│   ├── __init__.py           # public exports
│   ├── keys.py               # identities: secp256k1 signing + ECDH, ML-KEM-1024
│   ├── session.py            # hybrid handshake + HKDF key derivation
│   ├── message.py            # XChaCha20-Poly1305 channel + anti-replay
│   ├── signing.py            # ECDSA sign / verify (secp256k1, SHA-256)
│   └── demo.py               # Alice -> Bob round-trip demo
└── tests/
    └── test_nelex_crypto.py  # 11 tests, random keys every run
```

## How to submit a change

1. Fork the repository and create a branch from `main`
   (one branch per change, named after what it does, e.g.
   `docs/fix-diagram-label`).
2. Make the change, add tests, update the docs.
3. Run `make check` (tests + compile check) and `make demo`.
4. Open a pull request with: what changed, why, the test results you
   actually observed, and anything you could *not* verify.

## Reporting a security issue

Open a GitHub issue describing the problem precisely (which file, which
function, what input breaks the guarantee). Do not include real private
keys or real secret material in the issue — use freshly generated test
keys only.
