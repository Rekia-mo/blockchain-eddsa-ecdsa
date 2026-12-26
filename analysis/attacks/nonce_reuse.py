"""Attack 1 - ECDSA nonce reuse: recover the private key from two signatures.

In ECDSA each signature uses a secret random nonce k:

    r = (k*G).x mod n
    s = k^-1 * (z + r*d)  mod n        (z = hash(message), d = private key)

If k is ever reused for two different messages, r is identical in both
signatures and the two equations can be solved for k, then for d:

    s1 - s2 = k^-1 * (z1 - z2)          =>  k = (z1 - z2) / (s1 - s2)
    d       = (s1*k - z1) / r

This is not theoretical: it broke the PlayStation 3 firmware signing
(2010) and millions of Android Bitcoin wallets (2013, broken RNG).

Two demonstrations:
  A. reuse of an explicit k  (the classic algebraic attack)
  B. a short / biased k      (brute-forceable nonce, e.g. 16-bit RNG)

Run:  python analysis/attacks/nonce_reuse.py
"""
import pathlib
import secrets
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from ecdsa import ecdsa as ec


def recover_private_key(message1, signature1, message2, signature2):
    """Return (d, k) from two signatures made with the same nonce."""
    (r1, s1), (r2, s2) = signature1, signature2
    if r1 != r2:
        raise ValueError("r differs: the nonce k was not reused")
    z1, z2 = ec.hash_message(message1), ec.hash_message(message2)
    k = (z1 - z2) * ec.inv(s1 - s2, ec.N) % ec.N
    d = (s1 * k - z1) * ec.inv(r1, ec.N) % ec.N
    return d, k


def brute_force_nonce(r, limit):
    """Recover a small k by trying k = 1, 2, ... until (k*G).x mod n == r.

    Uses one point addition per guess (k*G = (k-1)*G + G), so each try is
    cheap: ~65k guesses take a couple of seconds in pure Python.
    """
    point = None
    for k in range(1, limit + 1):
        point = ec.point_add(point, ec.G)
        if point is not None and point[0] % ec.N == r:
            return k
    return None


def demo_reuse():
    print("=" * 66)
    print("A. Nonce reuse: two signatures, same k")
    print("=" * 66)
    d, Q = ec.generate_keypair()
    k = secrets.randbelow(ec.N - 1) + 1          # the implementation mistake
    m1 = b"pay 10 to alice"
    m2 = b"pay 999 to mallory"
    sig1 = ec.sign(d, m1, k=k, low_s=False)
    sig2 = ec.sign(d, m2, k=k, low_s=False)

    print(f"message 1 : {m1.decode()!r}  -> (r, s) = ({sig1[0]:x}..., {sig1[1]:x}...)")
    print(f"message 2 : {m2.decode()!r}  -> (r, s) = ({sig2[0]:x}..., {sig2[1]:x}...)")
    print(f"same r in both signatures ? {sig1[0] == sig2[0]}")

    d_rec, k_rec = recover_private_key(m1, sig1, m2, sig2)
    print(f"recovered nonce  k : {k_rec == k}")
    print(f"recovered private key d : {d_rec == d}")
    if d_rec != d:
        raise SystemExit("attack failed")

    # prove the recovered key is real: forge a signature that verifies
    # under the victim's public key
    forged = ec.sign(d_rec, b"transfer all funds to mallory")
    print(f"forge verifies under victim's public key : "
          f"{ec.verify(Q, b'transfer all funds to mallory', forged)}")
    return d, d_rec


def demo_short_nonce():
    print()
    print("=" * 66)
    print("B. Short (biased) nonce: brute-force k")
    print("=" * 66)
    d, Q = ec.generate_keypair()
    k = 0x1234                              # 4660 - a 16-bit-RNG style failure
    m = b"pay 10 to alice"
    r, s = ec.sign(d, m, k=k, low_s=False)

    k_found = brute_force_nonce(r, 0x10000)
    print(f"signing with k = {k} (only 16 bits of entropy)")
    print(f"brute-forced k : {k_found == k}  (k = {k_found})")
    z = ec.hash_message(m)
    d_rec = (s * k_found - z) * ec.inv(r, ec.N) % ec.N
    print(f"recovered private key d : {d_rec == d}")
    if d_rec != d:
        raise SystemExit("attack failed")
    print(f"recovered key signs a forgery that verifies : "
          f"{ec.verify(Q, b'forged', ec.sign(d_rec, b'forged'))}")


if __name__ == "__main__":
    demo_reuse()
    demo_short_nonce()
    print()
    print("Why the normal code path is safe: sign() without an explicit k")
    print("derives k deterministically from (private key, message) via")
    print("RFC 6979 - the same message always yields the same k, different")
    print("messages never share a k, and no RNG is involved at all.")
