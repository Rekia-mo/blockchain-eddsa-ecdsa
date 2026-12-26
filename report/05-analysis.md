# Section 5 — Security Analysis and Performance Evaluation

*Member 5 (`analysis/`) — attacks and benchmarks.*

---

## 5.1 Scope and methodology

This section covers the last two work items of the brief:

- **Security analysis (step d)** — four attack demonstrations run against the
  project's own code, plus the corresponding defences;
- **Experimental evaluation (step e)** — timing and size comparisons between
  ECDSA (secp256k1) and EdDSA (Ed25519), and between our from-scratch
  implementations and the `cryptography` reference library.

Everything below is reproducible on the same machine:

```bash
python -m unittest discover -v           # 29 tests, incl. RFC 6979 / RFC 8032 vectors
python analysis/attacks/nonce_reuse.py
python analysis/attacks/malleability.py
python analysis/attacks/replay.py
python analysis/attacks/eddsa_nonce_resistance.py
python analysis/benchmarks/benchmark_signatures.py     # writes results_signatures.csv
python analysis/benchmarks/benchmark_blockchain.py     # writes results_blockchain.csv
```

Environment: Python 3.11.15, Windows 11, pure-Python implementations
(standard library only; `cryptography` 50.0.0 used only as reference).
Timings are `time.perf_counter` wall-clock means over 100–300 iterations
(keygen) and 300 iterations (sign/verify); single machine, no isolation from
background load — treat them as order-of-magnitude figures, as is normal for
a Python implementation.

---

## 5.2 Attack 1 — ECDSA nonce reuse recovers the private key

**Theory.** An ECDSA signature is built from a secret nonce `k`:

```
r = (k·G).x mod n
s = k⁻¹·(z + r·d)  mod n          z = hash(message), d = private key
```

`k` appears in every signature. If the same `k` signs two different
messages, `r` is identical in both signatures and the two equations can be
solved directly:

```
s₁ − s₂ = k⁻¹·(z₁ − z₂)   ⟹   k = (z₁ − z₂)·(s₁ − s₂)⁻¹  mod n
d = (s₁·k − z₁)·r⁻¹        mod n
```

Two equations, two unknowns — the private key falls out with no brute force
at all. This is not hypothetical: it broke the **PlayStation 3 firmware
signing (2010, Sony used a fixed k)** and **~2 million Android Bitcoin
wallets (2013, broken RNG feeding k)**.

**Demonstration** (`analysis/attacks/nonce_reuse.py`), run against member 1's
implementation:

```
A. Nonce reuse: two signatures, same k
message 1 : 'pay 10 to alice'     -> (r, s) = (543934229af3cc2e..., df5fc370088098eb...)
message 2 : 'pay 999 to mallory'  -> (r, s) = (543934229af3cc2e..., ab8b94ef6a4ee4e9...)
same r in both signatures ? True
recovered nonce  k : True
recovered private key d : True
forge verifies under victim's public key : True
```

The recovered key is proved real by using it: a forgery over an arbitrary
message verifies under the victim's public key.

**Defence present in our code.** `ec.sign()` never uses an RNG for `k`: it
derives it deterministically from (private key, message) via **RFC 6979**
(HMAC-SHA256 DRBG). The same message always yields the same `k`, two
different messages can never share a `k`, and no randomness exists to
reuse. This is verified against the official RFC 6979 test vectors in
`tests/test_rfc6979.py` (appendix A.2.5 — our generator reproduces the
published `k` for both `sample` and `test` exactly).

## 5.3 Attack 2 — a short (biased) nonce is brute-forceable

Reuse is not the only way to lose `k`. If `k` has too little entropy — a
16-bit RNG, a truncated counter — an attacker can simply try values until
`(k·G).x mod n` matches the signature's `r`. Each guess costs one point
addition (incremental `k·G = (k−1)·G + G`), so 65 536 guesses take seconds
in pure Python.

```
B. Short (biased) nonce: brute-force k
signing with k = 4660 (only 16 bits of entropy)
brute-forced k : True  (k = 4660)
recovered private key d : True
recovered key signs a forgery that verifies : True
```

Even a *partially* biased `k` (e.g. a few missing high bits) is recoverable
from many signatures with lattice techniques (Howgrave-Graham–Smart,
Minerva, TPM-Fail) — the reason RFC 6979's deterministic derivation, and
Ed25519's design, both eliminate external entropy from signing entirely.

## 5.4 Attack 3 — signature malleability and the low-s defence

**Theory.** From a valid `(r, s)` anyone can build `(r, n−s)` — both
satisfy the verification equation (the equation is linear in `s`), and no
private key is needed. Nothing is forged, but the **bytes** change, so any
identifier derived from the signature/transaction can be mutated after the
fact. This was Bitcoin's transaction malleability problem, addressed by
BIP-62/BIP-146 with the **low-s rule**: accept only `s ≤ n/2`, making
exactly one of the two encodings valid.

**Demonstration** (`analysis/attacks/malleability.py`):

```
A. ECDSA malleability: weak verifier vs low-s verifier
original  (r, s)    verifies (default, low-s enforced) : True
malleated (r, n-s)  verifies (default, low-s enforced) : False
malleated (r, n-s)  verifies (require_low_s=False)     : True

B. Malleation inside a real transaction
honest transaction verifies                : True
malleated raw signature valid without low-s : True
malleated transaction verifies              : False
transaction bytes changed                   : True

C. Ed25519: S + L is rejected
honest signature verifies               : True
S + L signature verifies                : False
but the group equation still holds      : True
```

Points B and C deserve emphasis:

- **B** shows the defence is layered: the raw ECDSA math accepts the
  malleated pair (a "weak verifier" would be exploitable), but member 1's
  `verify(require_low_s=True)` and therefore member 4's
  `verify_transaction()` reject it — the transaction, and its Merkle leaf,
  cannot be mutated after signing.
- **C** shows Ed25519's malleation `S + L` still satisfies the group
  equation (because `L·B` is the identity), so the *only* thing stopping it
  is the explicit `S < L` range check of RFC 8032 step 3 — which member 2's
  `verify()` implements. Both schemes reach the same property by different
  routes: **each message has exactly one valid signature encoding**, which
  is what makes signature bytes usable as an identifier.

## 5.5 Attack 4 — transaction replay and the nonce counter

**Theory.** A signature says "I approved this payload" — by itself it says
*nothing about how many times* the payload may be executed. An observer can
re-broadcast a signed transaction verbatim.

**Demonstration** (`analysis/attacks/replay.py`):

```
A. Replay on the same chain
first submission accepted in block 1
replay rejected  -> ValueError('Invalid transaction.')
chain still valid after the attempt : True

B. Tampering with a replayed transaction
honest copy verifies      : True
amount 30 -> 3000 verifies: False

C. Cross-chain replay (residual risk)
same signed tx accepted on a SECOND independent chain
```

- **A** — member 4's defence: a per-sender nonce must increase by exactly
  1 per accepted transaction, checked against the whole chain history, so
  an exact copy fails on its second submission.
- **B** — the signature covers every field except itself, so a replayed
  copy can be submitted but never *edited*.
- **C** — an honest finding: our signed payload contains no chain id or
  timestamp, so a signature made on one ledger stays valid on an identical
  second ledger. Recommended countermeasure (report §5.8): bind a chain id
  into the signed bytes, as Ethereum does with EIP-155.

## 5.6 Why EdDSA resists the nonce failure class

ECDSA's security rests on three separate conditions on `k` — unpredictable,
never reused, never biased — and each has produced real key-exposure
bugs. Ed25519 (RFC 8032) removes the RNG from signing altogether:

```
r = SHA-512(prefix ‖ M) mod L        prefix = second half of the expanded key
```

The nonce is a pure function of key and message (`eddsa_nonce_resistance.py`):

```
A. Ed25519 signing is deterministic (no RNG at all)
sign(key, msg) called twice -> identical   : True

B. Different messages -> different nonces
EdDSA nonce r(M1) == r(M2)                : False
ECDSA RFC6979 k(M1) == k(M2)              : False

C. The difference: ECDSA CAN be handed an external k, EdDSA cannot
same explicit k used twice -> same r       : True
private key recovered from those 2 sigs    : True
```

Consequences:

1. **No randomness to get wrong** — the entire RNG-failure class (Android
   2013, PS3 2010) does not exist for Ed25519; the same holds for our
   ECDSA via RFC 6979.
2. **Determinism without reuse** — the same message repeating produces the
   same `k` (harmless: the message is identical), while any message change
   re-derives an unrelated nonce through SHA-512's avalanche effect.
3. **API-level structural difference** — member 2's `sign()` has no `k`
   parameter at all: a caller *cannot* repeat a nonce even by mistake,
   whereas member 1's ECDSA exposes `k` (intentionally, as the attack hook
   this analysis uses).
4. **Side channels — honest caveat**: this resistance covers *nonce*
   failures, not timing. Both implementations use variable-time Python
   arithmetic (double-and-add with data-dependent branches), so a co-located
   attacker measuring point operations could in principle leak key bits.
   Production libraries (including `cryptography`, used below) use
   constant-time scalar multiplication. Ed25519's design also *reduces* the
   side-channel surface in one specific way: because the nonce is
   reproducible from public inputs, implementations can re-derive it instead
   of keeping a secret random state in memory.

---

## 5.7 Experimental evaluation

### 5.7.1 Signature operations — our implementations vs the reference library

`analysis/benchmarks/benchmark_signatures.py` (writes
`results_signatures.csv`); keygen mean over 100 runs, sign/verify mean over
300 runs, same machine and interpreter for every row.

| metric | ECDSA (ours) | EdDSA (ours) | ECDSA (`cryptography`) | EdDSA (`cryptography`) |
|---|---|---|---|---|
| key generation | 22 259 µs | 42 682 µs | 1 591 µs | 107 µs |
| sign | 22 472 µs | 93 300 µs | 1 445 µs | 137 µs |
| verify | 44 598 µs | 90 908 µs | 1 472 µs | 313 µs |
| signs / s | 44.5 | 10.7 | 692.2 | 7 283.4 |
| verifies / s | 22.4 | 11.0 | 679.4 | 3 194.9 |
| private key | 32 B | 32 B | 32 B | 32 B |
| public key | 64 B | 32 B | 64 B (raw) | 32 B |
| signature | 64 B | 64 B | 64–72 B (DER) | 64 B |

**Reading the numbers:**

1. **Sizes.** Both schemes produce 64-byte signatures and 32-byte private
   keys. The difference is the public key: **ECDSA must publish a curve
   point (64 B raw, x‖y) where Ed25519 publishes a compressed encoding
   (32 B)** — a 2× saving that repeats in every certificate, transaction
   and handshake. The reference ECDSA row also shows real-world DER
   encoding adds ~7 bytes of ASN.1 overhead versus our fixed 64-byte
   encoding (our format is analogous to Bitcoin's "raw" r‖s).
2. **Our ECDSA is 1.9× faster than our EdDSA** at keygen, **4.2×** at
   signing, **2.0×** at verification. Two structural reasons: ECDSA's
   default path performs **one** scalar multiplication per sign
   (`k·G`; the public key is precomputed) while Ed25519 recomputes
   `A = a·B` on every sign (3 scalar multiplications total), and each
   Edwards addition needs **two** modular inversions where a Weierstrass
   addition needs one. Note this is a property of *these implementations*,
   not of the schemes: Ed25519 in the reference library is the *faster* of
   the two.
3. **Our code is 14×–680× slower than `cryptography`** (ECDSA: 14–30×;
   EdDSA: 290–680×). Expected: ours is didactic pure Python with
   big-int modular inversion per point addition; the library is optimized
   C with constant-time arithmetic. The gap measures exactly what
   "from scratch for understanding, then compare with a reference library"
   is meant to reveal — and it is also why the library's timings are the
   ones to trust for any real deployment.
4. **Verification costs about 2× signing for ECDSA** (two scalar
   multiplications in verify vs one in sign) — consistent with the theory.

### 5.7.2 Blockchain throughput

`analysis/benchmarks/benchmark_blockchain.py` (writes
`results_blockchain.csv`):

| metric | value |
|---|---|
| mining, difficulty 2 (pure PoW, 150 blocks) | **5.26 ms/block** |
| mining, difficulty 3 (pure PoW, 150 blocks) | **70.6 ms/block** |
| full `validate_chain()` on a 10-block / 10-tx chain (mean of 20 runs) | **670.2 ms** |
| validation throughput | **16.4 blocks/s — 14.9 tx/s** |
| single transaction verification, ECDSA | 45 244 µs → **22.1 tx/s** |
| single transaction verification, EdDSA | 97 790 µs → **10.2 tx/s** |

**Reading the numbers:**

1. **Mining scales with the difficulty target as expected**: one extra
   difficulty digit multiplies expected hashes by 16 (16 → 256), and the
   measured cost grew 13.4× — the difference is fixed per-hash overhead
   (JSON serialisation + SHA-256) dominating at difficulty 2.
2. **Validation is dominated by signature re-verification, not hashing.**
   `validate_chain()` re-checks the Merkle roots and proof-of-work quickly,
   then re-runs the transaction validator over the *entire history* — 10
   signatures at ~45–98 ms each accounts for essentially all of the 670 ms.
   Throughput therefore reflects the signature mix of the chain (here 5
   ECDSA + 5 EdDSA transactions).
3. **The design is O(history) per validation** — every `validate_chain()`
   re-verifies every transaction ever made. Correct for a teaching chain
   (and matches the "validate everything" spirit of a full node), but a
   production system caches validated state or uses UTXO-style checks
   instead of replaying history. See §5.8.

---

## 5.8 Critical analysis and limitations

1. **Timing side channels (both schemes, both implementations).**
   Double-and-add is variable-time; a co-located attacker who can measure
   operation durations could leak key bits. Ed25519's *nonce design* removes
   the random-nonce attack surface (§5.6), but does not make *this Python
   code* constant-time. Mitigation for real use: delegate to
   `cryptography` (as our RFC 8032 cross-check test already does).
2. **Cross-chain replay is open** (§5.5 C). The signed payload has no
   chain id / expiry. Fix: include a chain id (EIP-155 style) and optionally
   a timestamp window in `signing_bytes()`.
3. **Full-history re-validation** (§5.7.2) limits throughput growth as the
   chain lengthens; acceptable here, but it is the first thing to change in
   a larger system.
4. **The ECDSA attack hook is deliberately dangerous.** `sign(..., k=...)`
   exists for this analysis; in a production fork it should be removed or
   hard-guarded, since any caller-supplied `k` re-opens §5.2–5.3.
5. **Malleability defences are checks, not properties.** Both schemes stay
   safe only because `verify()` actively rejects high `s` / `S ≥ L`
   (§5.4) — removing those two lines silently re-opens transaction
   mutation. The tests in `tests/test_analysis.py` pin both behaviours so
   the defence cannot regress unnoticed.
6. **Benchmark honesty.** Single machine, no warm-up discard, background
   load not controlled; means reported without confidence intervals. The
   order-of-magnitude conclusions (14×–680× vs the library, ECDSA ≈ 2–4×
   faster than EdDSA *in these implementations*, Ed25519's 32-byte public
   key) are far outside the noise, but the microsecond-level figures should
   not be quoted as precise constants.

## 5.9 Conclusion

All four required attacks were demonstrated against the project's own
code, and every corresponding defence was shown to hold and is pinned by
tests (29 tests total, including the official **RFC 6979** and **RFC 8032**
vectors): ECDSA's RFC 6979 nonce generation and low-s rule, Ed25519's
deterministic nonce and `S < L` check, and the per-sender nonce counter for
replay. On performance, ECDSA (as implemented here) signs and verifies
roughly 2–4× faster than EdDSA, while Ed25519 halves public-key size and —
in the reference library — is the faster scheme overall; both from-scratch
implementations are 14×–680× slower than `cryptography`, which is the
expected price of writing crypto for understanding rather than for
production.
