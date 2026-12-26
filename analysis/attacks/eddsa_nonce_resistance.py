"""Why EdDSA resists the nonce attacks that break ECDSA.

ECDSA's security depends on a per-signature secret k that must be
unpredictable AND never reused AND never biased - three separate ways to
lose the private key (see nonce_reuse.py). If k comes from an RNG, every
RNG bug becomes a key-exposure bug: that is exactly the Android
SecureRandom failure of 2013 and Sony's fixed RNG of 2010.

Ed25519 (RFC 8032) removes the RNG from signing entirely:

    r = SHA-512(prefix || M)  mod L        (prefix = half of the expanded key)

The nonce is a pure function of the secret key and the message:
  - the same (key, message) always gives the same nonce -> deterministic,
    so there is no randomness to reuse, bias or leak;
  - different messages give different nonces (one extra bit of message
    changes the whole hash - the avalanche effect);
  - an attacker who sees many signatures learns nothing about the nonce
    that could be solved for the key, because the nonce never depended on
    a hidden random seed in the first place.

Demonstrations:
  A. signing is deterministic: same key + message -> identical signature,
     with zero RNG calls in the signing path
  B. derived nonces differ across messages (ECDSA too, via RFC 6979)
  C. what an attacker CAN still do with ECDSA if the developer hands
     sign() an explicit k - recover the key (see nonce_reuse.py)

Run:  python analysis/attacks/eddsa_nonce_resistance.py
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ecdsa import ecdsa as ec
from eddsa import eddsa
from eddsa.curve import L


def demo_deterministic_signing():
    print("=" * 66)
    print("A. Ed25519 signing is deterministic (no RNG at all)")
    print("=" * 66)
    sk, pk = eddsa.generate_keypair()
    m = b"pay 10 to alice"
    sig1 = eddsa.sign(sk, m)
    sig2 = eddsa.sign(sk, m)
    print(f"sign(key, msg) called twice -> identical   : {sig1 == sig2}")
    print(f"signature length (bytes)                   : {len(sig1)}")
    print("-> signing uses SHA-512 only; there is no random value to get")
    print("   wrong, so the entire nonce-failure class does not apply.")


def demo_nonces_differ():
    print()
    print("=" * 66)
    print("B. Different messages -> different nonces")
    print("=" * 66)
    sk, _ = eddsa.generate_keypair()
    _, prefix = eddsa._expand(sk)
    m1, m2 = b"pay 10 to alice", b"pay 10 to alice2"
    r1 = eddsa._hash_int(prefix + m1) % L
    r2 = eddsa._hash_int(prefix + m2) % L
    print(f"EdDSA nonce r(M1) == r(M2)                : {r1 == r2}")
    print(f"  r(M1) = {r1:064x}")
    print(f"  r(M2) = {r2:064x}")

    d, _ = ec.generate_keypair()
    k1 = ec.rfc6979_nonce(d, m1)
    k2 = ec.rfc6979_nonce(d, m2)
    print(f"ECDSA RFC6979 k(M1) == k(M2)              : {k1 == k2}")
    print("-> a single flipped message bit re-derives an unrelated nonce in")
    print("   both schemes; neither shares a k between two messages.")


def demo_ecdsa_with_attacker_k():
    print()
    print("=" * 66)
    print("C. The difference: ECDSA CAN be handed an external k, EdDSA cannot")
    print("=" * 66)
    d, Q = ec.generate_keypair()
    k = 0xCAFEBABEDEADBEEF
    m1, m2 = b"msg one", b"msg two"
    s1 = ec.sign(d, m1, k=k, low_s=False)
    s2 = ec.sign(d, m2, k=k, low_s=False)
    print(f"same explicit k used twice -> same r       : {s1[0] == s2[0]}")

    # recover the key exactly as nonce_reuse.py does
    z1, z2 = ec.hash_message(m1), ec.hash_message(m2)
    k_rec = (z1 - z2) * ec.inv(s1[1] - s2[1], ec.N) % ec.N
    d_rec = (s1[1] * k_rec - z1) * ec.inv(s1[0], ec.N) % ec.N
    print(f"private key recovered from those 2 sigs    : {d_rec == d}")
    print("-> EdDSA's API has no k parameter at all: the nonce is derived")
    print("   internally, so a caller can never repeat this mistake.")


if __name__ == "__main__":
    demo_deterministic_signing()
    demo_nonces_differ()
    demo_ecdsa_with_attacker_k()
    print()
    print("Residual caveat (report section 5.5): this protects against nonce")
    print("failures, not against timing side channels - both implementations")
    print("here use variable-time Python arithmetic, which a co-located")
    print("attacker could in principle measure.")
