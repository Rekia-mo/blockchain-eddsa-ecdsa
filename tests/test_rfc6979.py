"""Official RFC 6979 test vectors for the deterministic nonce (k).

RFC 6979 appendix A.2.5 gives known k values for ECDSA over NIST P-256.
The nonce generation (HMAC-SHA256 DRBG) is independent of the curve's
point arithmetic - it only depends on the private key x, the message hash
and the curve order q - so the vectors verify our rfc6979_nonce()
directly: pass the P-256 order as q and compare against the published k.

This closes the brief's requirement of testing against "vecteurs de test
RFC 6979" (RFC 8032 vectors live in test_signatures.py and
test_eddsa_rfc8032_extra.py).
"""
import unittest

from ecdsa import ecdsa as ec

# RFC 6979 A.2.5: ECDSA, 256 bits (prime field, NIST P-256), SHA-256
P256_Q = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
PRIVATE_KEY = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721

RFC6979_VECTORS = [
    (b"sample",
     0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60),
    (b"test",
     0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0),
]


class TestRFC6979(unittest.TestCase):
    def test_official_nonce_vectors(self):
        """rfc6979_nonce must reproduce the k values published in RFC 6979."""
        for message, expected_k in RFC6979_VECTORS:
            with self.subTest(message=message):
                self.assertEqual(
                    ec.rfc6979_nonce(PRIVATE_KEY, message, q=P256_Q),
                    expected_k,
                )

    def test_deterministic_on_secp256k1(self):
        """Default path (secp256k1): same inputs -> same k, always in range."""
        k1 = ec.rfc6979_nonce(1, b"Satoshi Nakamoto")
        k2 = ec.rfc6979_nonce(1, b"Satoshi Nakamoto")
        self.assertEqual(k1, k2)
        self.assertTrue(1 <= k1 < ec.N)
        # different message -> different nonce (no reuse across messages)
        k3 = ec.rfc6979_nonce(1, b"Satoshi Nakamota")
        self.assertNotEqual(k1, k3)


if __name__ == "__main__":
    unittest.main()
