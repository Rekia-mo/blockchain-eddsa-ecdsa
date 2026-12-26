"""Benchmark: blockchain throughput - mining, chain validation, tx checks.

Measures the parts of the ledger that consume signature work:
  - mining time per block (proof of work, difficulty 2 and 3)
  - full-chain validation time and throughput (blocks/s, tx/s)
  - single-transaction verification throughput for each signature scheme

Run:  python analysis/benchmarks/benchmark_blockchain.py
Writes: analysis/benchmarks/results_blockchain.csv
"""
import csv
import pathlib
import statistics
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from blockchain.blockchain import Blockchain
from ecdsa import api as ecdsa_api
from eddsa import eddsa as eddsa_scheme
from transactions.transaction import create_transaction, verify_transaction
from transactions.validation import make_validator

N_CHAINS, N_VALIDATE, N_TX_VERIFY = 3, 20, 300
CHAIN_BLOCKS = 10
RESULTS = pathlib.Path(__file__).with_name("results_blockchain.csv")


def build_chain(difficulty=2, blocks=CHAIN_BLOCKS):
    """A chain with `blocks` mined blocks, alternating both schemes."""
    ecdsa_sk, ecdsa_pk = ecdsa_api.generate_keypair()
    eddsa_sk, eddsa_pk = eddsa_scheme.generate_keypair()
    balances = {ecdsa_pk.hex(): 1000, eddsa_pk.hex(): 1000}
    chain = Blockchain(difficulty=difficulty,
                       validator=make_validator(balances))
    for i in range(blocks):
        if i % 2 == 0:
            tx = create_transaction("ecdsa", ecdsa_sk, ecdsa_pk,
                                    eddsa_pk.hex(), 1, i // 2)
        else:
            tx = create_transaction("eddsa", eddsa_sk, eddsa_pk,
                                    ecdsa_pk.hex(), 1, i // 2)
        chain.add_block([tx])
    return chain


def bench_mining():
    """Pure proof-of-work cost: build a block with a static dummy tx, then mine.

    (Signing is benchmarked separately - including it here would measure
    signature time, not mining.)
    """
    from blockchain.block import Block
    from blockchain.proof_of_work import mine_block

    out = {}
    for difficulty in (2, 3):
        samples = []
        for i in range(150):
            block = Block(index=i, transactions=[{"id": i}],
                          previous_hash="0" * 64)
            t0 = time.perf_counter()
            mine_block(block, difficulty)
            samples.append((time.perf_counter() - t0) * 1e3)
        out[difficulty] = round(statistics.mean(samples), 3)
    return out


def bench_validation():
    chain = build_chain(difficulty=2)
    assert chain.validate_chain()
    samples = []
    for _ in range(N_VALIDATE):
        t0 = time.perf_counter()
        chain.validate_chain()
        samples.append((time.perf_counter() - t0) * 1e3)
    mean_ms = statistics.mean(samples)
    blocks = len(chain.chain)
    txs = sum(len(b.transactions) for b in chain.chain)
    return {
        "mean_ms": round(mean_ms, 2),
        "blocks": blocks,
        "txs": txs,
        "blocks_per_s": round(blocks / (mean_ms / 1e3), 1),
        "txs_per_s": round(txs / (mean_ms / 1e3), 1),
    }


def bench_tx_verify():
    out = {}
    for name, scheme in (("ecdsa", ecdsa_api), ("eddsa", eddsa_scheme)):
        sk, pk = scheme.generate_keypair()
        tx = create_transaction(name, sk, pk, "cc" * 32, 1, 0)
        samples = []
        for _ in range(N_TX_VERIFY):
            t0 = time.perf_counter()
            verify_transaction(tx)
            samples.append((time.perf_counter() - t0) * 1e6)
        mean_us = statistics.mean(samples)
        out[name] = {"mean_us": round(mean_us, 1),
                     "per_s": round(1e6 / mean_us, 1)}
    return out


def main():
    print("mining: mean ms/block over", N_CHAINS, "chains of 5 blocks")
    mining = bench_mining()
    print("  difficulty 2:", mining[2], "ms | difficulty 3:", mining[3], "ms")

    print(f"validation: mean of {N_VALIDATE} runs on a {CHAIN_BLOCKS}-block chain")
    val = bench_validation()
    print(f"  {val['mean_ms']} ms -> {val['blocks_per_s']} blocks/s, "
          f"{val['txs_per_s']} tx/s")

    print(f"transaction verification: mean of {N_TX_VERIFY} runs")
    txv = bench_tx_verify()
    print(f"  ecdsa {txv['ecdsa']['mean_us']} us ({txv['ecdsa']['per_s']}/s)"
          f" | eddsa {txv['eddsa']['mean_us']} us ({txv['eddsa']['per_s']}/s)")

    rows = [
        {"metric": "mining_ms_block_d2", "value": mining[2]},
        {"metric": "mining_ms_block_d3", "value": mining[3]},
        {"metric": "validate_chain_mean_ms", "value": val["mean_ms"]},
        {"metric": "validate_blocks_per_s", "value": val["blocks_per_s"]},
        {"metric": "validate_txs_per_s", "value": val["txs_per_s"]},
        {"metric": "tx_verify_ecdsa_us", "value": txv["ecdsa"]["mean_us"]},
        {"metric": "tx_verify_eddsa_us", "value": txv["eddsa"]["mean_us"]},
    ]
    with open(RESULTS, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["metric", "value"])
        writer.writeheader()
        writer.writerows(rows)
    print(f"written: {RESULTS}")


if __name__ == "__main__":
    main()
