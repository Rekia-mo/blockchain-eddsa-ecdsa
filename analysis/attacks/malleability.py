"""Attack 2 - ECDSA / EdDSA signature malleability and the low-s defence.

Malleability: from a valid signature (r, s) an attacker can always build a
SECOND valid signature (r, n - s) without knowing the private key, because
both satisfy the verification equation. Nothing is forged - but the bytes
of the signature change, so anything that treats the signature (or a
transaction id derived from it) as a unique identifier can be mutated
after the fact. This was Bitcoin's "transaction malleability" problem,
fixed by BIP-62 / BIP-146 with the "low-s" rule: verifiers accept only
s <= n/2, so exactly one of (r, s) and (r, n-s) can ever be valid.

Ed25519 defends the same way: verification rejects S >= L outright.

Demonstrations:
  A. ECDSA: forge (r, n-s), show a weak verifier accepts, the fixed one rejects
  B. the same malleated signature inside an actual transaction
  C. Ed25519: S + L is rejected, even though the equation still holds

Run:  python analysis/attacks/malleability.py
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ecdsa import ecdsa as ec
from ecdsa import api as ecdsa_api
from eddsa import eddsa
from eddsa.curve import L, B, scalar_mult
from transactions.transaction import (
    create_transaction,
    signing_bytes,
    verify_transaction,
)


def malleate(signature):
    """(r, s) -> (r, n - s): a second signature valid without the low-s rule."""
    r, s = signature
    return (r, ec.N - s)


def demo_weak_vs_strong_verifier():
    print("=" * 66)
    print("A. ECDSA malleability: weak verifier vs low-s verifier")
    print("=" * 66)
    d, Q = ec.generate_keypair()
    m = b"pay 10 to alice"
    sig = ec.sign(d, m)
    forged = malleate(sig)

    print(f"original  (r, s)    verifies (default, low-s enforced) : "
          f"{ec.verify(Q, m, sig)}")
    print(f"malleated (r, n-s)  verifies (default, low-s enforced) : "
          f"{ec.verify(Q, m, forged)}")
    print(f"malleated (r, n-s)  verifies (require_low_s=False)     : "
          f"{ec.verify(Q, m, forged, require_low_s=False)}")
    print(f"the two signatures are distinct objects                : "
          f"{sig != forged}")
    print("-> a verifier WITHOUT the low-s rule accepts two different byte")
    print("   encodings of the same message's signature.")
    return sig, forged


def demo_in_transaction():
    print()
    print("=" * 66)
    print("B. Malleation inside a real transaction")
    print("=" * 66)
    d, Q = ecdsa_api.generate_keypair()          # bytes keys, as transactions use
    tx = create_transaction("ecdsa", d, Q, "ab" * 32, 10, 0)
    print(f"honest transaction verifies                : "
          f"{verify_transaction(tx)}")

    raw = bytes.fromhex(tx["signature"])
    r_i, s_i = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    malleated_sig = r_i.to_bytes(32, "big") + (ec.N - s_i).to_bytes(32, "big")
    tx2 = dict(tx, signature=malleated_sig.hex())

    # the raw malleated signature IS mathematically valid ...
    Q_point = (int.from_bytes(Q[:32], "big"), int.from_bytes(Q[32:], "big"))
    weak_ok = ec.verify(Q_point, signing_bytes(tx), (r_i, ec.N - s_i),
                        require_low_s=False)
    print(f"malleated raw signature valid without low-s : {weak_ok}")
    # ... but the transaction layer rejects it
    print(f"malleated transaction verifies              : "
          f"{verify_transaction(tx2)}")
    print(f"transaction bytes changed                   : {tx != tx2}")
    print("-> the low-s rule inside verify() makes the signature encoding")
    print("   unique, so neither the transaction nor its Merkle leaf can be")
    print("   mutated after signing.")


def demo_eddsa():
    print()
    print("=" * 66)
    print("C. Ed25519: S + L is rejected")
    print("=" * 66)
    sk, pk = eddsa.generate_keypair()
    m = b"pay 10 to alice"
    sig = eddsa.sign(sk, m)
    R, S = sig[:32], int.from_bytes(sig[32:], "little")
    sig2 = R + (S + L).to_bytes(32, "little")

    print(f"honest signature verifies               : {eddsa.verify(pk, m, sig)}")
    print(f"S + L signature verifies                : {eddsa.verify(pk, m, sig2)}")
    print(f"but the group equation still holds      : "
          f"{scalar_mult(S + L, B) == scalar_mult(S, B)}")
    print("-> (S+L)*B == S*B because L*B is the identity; the ONLY thing")
    print("   stopping malleability is the explicit range check S < L in")
    print("   verify() (RFC 8032 step 3).")


if __name__ == "__main__":
    demo_weak_vs_strong_verifier()
    demo_in_transaction()
    demo_eddsa()
    print()
    print("Take-away: both schemes range-check s, so each message has exactly")
    print("one valid signature encoding - a prerequisite for treating a")
    print("signature (or tx id) as a unique identifier.")
