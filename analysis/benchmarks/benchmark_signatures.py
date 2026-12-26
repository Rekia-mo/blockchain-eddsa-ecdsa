"""Benchmark: ECDSA vs EdDSA key generation, signing and verification.

Measures wall-clock time for each operation (mean and median over N
iterations) plus key/signature sizes, using the same bytes-based API the
transaction layer uses for both schemes.

Run:  python analysis/benchmarks/benchmark_signatures.py
Writes: analysis/benchmarks/results_signatures.csv
"""
import csv
import pathlib
import statistics
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ecdsa import api as ecdsa_api
from eddsa import eddsa as eddsa_scheme

N_KEYGEN, N_SIGN, N_VERIFY = 100, 300, 300
RESULTS = pathlib.Path(__file__).with_name("results_signatures.csv")


def timeit(fn, n):
    """Return (mean_us, median_us) over n calls."""
    samples = []
    for _ in range(n):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1e6)
    return statistics.mean(samples), statistics.median(samples)


def bench_scheme(name, scheme):
    sk, pk = scheme.generate_keypair()
    msg = b"benchmark message for timing sign/verify"
    sig = scheme.sign(sk, msg)

    keygen_mean, keygen_median = timeit(scheme.generate_keypair, N_KEYGEN)
    sign_mean, sign_median = timeit(lambda: scheme.sign(sk, msg), N_SIGN)
    verify_mean, verify_median = timeit(lambda: scheme.verify(pk, msg, sig), N_VERIFY)

    row = {
        "scheme": name,
        "keygen_mean_us": round(keygen_mean, 1),
        "keygen_median_us": round(keygen_median, 1),
        "sign_mean_us": round(sign_mean, 1),
        "sign_median_us": round(sign_median, 1),
        "verify_mean_us": round(verify_mean, 1),
        "verify_median_us": round(verify_median, 1),
        "private_key_bytes": len(sk),
        "public_key_bytes": len(pk),
        "signature_bytes": len(sig),
        "signs_per_s": round(1e6 / sign_mean, 1),
        "verifies_per_s": round(1e6 / verify_mean, 1),
    }
    return row


def bench_reference_library():
    """Same three operations with the `cryptography` reference library."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec as ref_ec
    from cryptography.hazmat.primitives.asymmetric import ed25519 as ref_ed

    msg = b"benchmark message for timing sign/verify"

    ec_key = ref_ec.generate_private_key(ref_ec.SECP256K1())
    ec_sig = ec_key.sign(msg, ref_ec.ECDSA(hashes.SHA256()))
    ed_key = ref_ed.Ed25519PrivateKey.generate()
    ed_sig = ed_key.sign(msg)

    def row(name, keygen, sign, verify, pub_bytes, sig_bytes):
        kg, _ = timeit(keygen, N_KEYGEN)
        sg, _ = timeit(lambda: sign(), N_SIGN)
        vf, _ = timeit(lambda: verify(), N_VERIFY)
        return {
            "scheme": name,
            "keygen_mean_us": round(kg, 1),
            "sign_mean_us": round(sg, 1),
            "verify_mean_us": round(vf, 1),
            "public_key_bytes": pub_bytes,
            "signature_bytes": sig_bytes,
        }

    return [
        row("ECDSA (secp256k1) - cryptography",
            lambda: ref_ec.generate_private_key(ref_ec.SECP256K1()),
            lambda: ec_key.sign(msg, ref_ec.ECDSA(hashes.SHA256())),
            lambda: ec_key.public_key().verify(ec_sig, msg,
                                               ref_ec.ECDSA(hashes.SHA256())),
            64, len(ec_sig)),
        row("EdDSA (Ed25519) - cryptography",
            lambda: ref_ed.Ed25519PrivateKey.generate(),
            lambda: ed_key.sign(msg),
            lambda: ed_key.public_key().verify(ed_sig, msg),
            32, len(ed_sig)),
    ]


def main():
    import platform
    print(f"Python {platform.python_version()} | iterations: "
          f"keygen={N_KEYGEN}, sign={N_SIGN}, verify={N_VERIFY}")
    rows = [
        bench_scheme("ECDSA (secp256k1)", ecdsa_api),
        bench_scheme("EdDSA (Ed25519)", eddsa_scheme),
    ]
    ref_rows = bench_reference_library()

    cols = list(rows[0])
    with open(RESULTS, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        writer.writerows(rows)
        for r in ref_rows:
            writer.writerow({c: r.get(c, "") for c in cols})

    # markdown table for the report
    print()
    print("| metric | ECDSA (secp256k1) | EdDSA (Ed25519) |")
    print("|---|---|---|")
    labels = [
        ("keygen mean", "keygen_mean_us", "us"),
        ("sign mean", "sign_mean_us", "us"),
        ("verify mean", "verify_mean_us", "us"),
        ("signs/s", "signs_per_s", ""),
        ("verifies/s", "verifies_per_s", ""),
        ("private key", "private_key_bytes", "B"),
        ("public key", "public_key_bytes", "B"),
        ("signature", "signature_bytes", "B"),
    ]
    for label, key, unit in labels:
        print(f"| {label} | {rows[0][key]}{unit} | {rows[1][key]}{unit} |")

    print()
    print("reference library (`cryptography`), same machine:")
    print("| metric | ECDSA - cryptography | EdDSA - cryptography |")
    print("|---|---|---|")
    for label, key, unit in labels:
        print(f"| {label} | {ref_rows[0].get(key, '')}{unit} "
              f"| {ref_rows[1].get(key, '')}{unit} |")
    print(f"\nwritten: {RESULTS}")


if __name__ == "__main__":
    main()
