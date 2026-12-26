# Blockchain with EdDSA and ECDSA Signed Transactions

ARMO M1 SSI project — a minimal blockchain whose transactions can be signed with
either **ECDSA** (secp256k1, as used by Bitcoin/Ethereum) or **EdDSA** (Ed25519,
as used by Solana/Cardano), both implemented from scratch, so the two schemes can
be compared for correctness, performance and robustness against implementation
flaws.

## Structure

```
├── ecdsa/          ECDSA on secp256k1 (member 1)
├── eddsa/          Ed25519 / EdDSA (member 2)
├── blockchain/     Blocks, Merkle tree, proof of work, chain validation (member 3)
├── transactions/   Signed transactions, balances, replay protection (member 4)
├── analysis/       Security attacks and performance benchmarks (member 5)
├── report/         One report section per member
├── tests/          Unit tests (RFC 6979 / RFC 8032 test vectors)
└── main.py         Demo: two parties exchanging value across both schemes
```

## Running

```bash
python main.py                  # build a small chain and validate it
python -m unittest discover -v  # run the test suite (29 tests)
```

### Analysis (member 5)

```bash
python analysis/attacks/nonce_reuse.py              # ECDSA nonce reuse + short-nonce key recovery
python analysis/attacks/malleability.py             # (r, n-s) malleation, low-s and S < L defences
python analysis/attacks/replay.py                   # replay protection + cross-chain caveat
python analysis/attacks/eddsa_nonce_resistance.py   # why Ed25519 cannot fail like ECDSA's nonce
python analysis/benchmarks/benchmark_signatures.py  # sign/verify/keygen timings + sizes (CSV)
python analysis/benchmarks/benchmark_blockchain.py # mining + validation throughput (CSV)
```

Findings, tables and the critical analysis live in
[`report/05-analysis.md`](report/05-analysis.md); raw numbers are written
to `analysis/benchmarks/results_*.csv`.

Python 3.8+, standard library only (`cryptography` is optional, used only to
cross-check Ed25519 against a reference library).

## How transactions work

Each transaction carries a `scheme` field (`"ecdsa"` or `"eddsa"`), so both
signature types coexist in the same network. The signature covers every field
except the signature itself. Per-sender nonce counters prevent replay, and
balances are validated against the full chain history.
