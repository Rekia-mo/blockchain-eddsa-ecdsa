"""Tests for member 5's analysis: attacks must actually break, defences
must actually hold, and the benchmarked sizes must match the report.

Each test pins one claim made in report/05-analysis.md.
"""
import unittest

from analysis.attacks import malleability, nonce_reuse
from ecdsa import api as ecdsa_api
from ecdsa import ecdsa as ec
from eddsa import eddsa
from eddsa.curve import B, L, scalar_mult
from transactions.transaction import create_transaction, verify_transaction
from transactions.validation import make_validator


class TestNonceReuseAttack(unittest.TestCase):
    def test_reused_nonce_exposes_private_key(self):
        d, Q = ec.generate_keypair()
        k = 0x1234567890ABCDEF
        m1, m2 = b"pay 10", b"pay 999"
        sig1 = ec.sign(d, m1, k=k, low_s=False)
        sig2 = ec.sign(d, m2, k=k, low_s=False)

        self.assertEqual(sig1[0], sig2[0])          # same r = same k
        d_rec, k_rec = nonce_reuse.recover_private_key(m1, sig1, m2, sig2)
        self.assertEqual(k_rec, k)
        self.assertEqual(d_rec, d)
        # recovered key really signs for the victim
        self.assertTrue(ec.verify(Q, b"forged", ec.sign(d_rec, b"forged")))

    def test_attack_refuses_unrelated_signatures(self):
        d, _ = ec.generate_keypair()
        sig1 = ec.sign(d, b"m1")
        sig2 = ec.sign(d, b"m2")                    # fresh RFC 6979 nonce
        with self.assertRaises(ValueError):
            nonce_reuse.recover_private_key(b"m1", sig1, b"m2", sig2)

    def test_short_nonce_is_brute_forceable(self):
        d, Q = ec.generate_keypair()
        k = 0x1234                                  # 4660
        m = b"pay 10"
        r, s = ec.sign(d, m, k=k, low_s=False)
        k_found = nonce_reuse.brute_force_nonce(r, 0x2000)
        self.assertEqual(k_found, k)
        z = ec.hash_message(m)
        d_rec = (s * k_found - z) * ec.inv(r, ec.N) % ec.N
        self.assertEqual(d_rec, d)
        self.assertTrue(ec.verify(Q, m, ec.sign(d_rec, m)))


class TestMalleability(unittest.TestCase):
    def test_ecdsa_malleation_and_low_s_defence(self):
        d, Q = ec.generate_keypair()
        m = b"pay 10"
        sig = ec.sign(d, m)
        forged = malleability.malleate(sig)
        self.assertNotEqual(sig, forged)
        self.assertTrue(ec.verify(Q, m, sig))
        self.assertFalse(ec.verify(Q, m, forged))            # low-s blocks it
        self.assertTrue(ec.verify(Q, m, forged, require_low_s=False))

    def test_malleated_transaction_is_rejected(self):
        sk, pk = ecdsa_api.generate_keypair()
        tx = create_transaction("ecdsa", sk, pk, "ab" * 32, 10, 0)
        self.assertTrue(verify_transaction(tx))
        raw = bytes.fromhex(tx["signature"])
        r_i = int.from_bytes(raw[:32], "big")
        s_i = int.from_bytes(raw[32:], "big")
        forged = r_i.to_bytes(32, "big") + (ec.N - s_i).to_bytes(32, "big")
        self.assertFalse(verify_transaction(dict(tx, signature=forged.hex())))

    def test_eddsa_s_plus_l_is_rejected(self):
        sk, pk = eddsa.generate_keypair()
        m = b"pay 10"
        sig = eddsa.sign(sk, m)
        R, S = sig[:32], int.from_bytes(sig[32:], "little")
        sig2 = R + (S + L).to_bytes(32, "little")
        self.assertTrue(eddsa.verify(pk, m, sig))
        self.assertFalse(eddsa.verify(pk, m, sig2))
        # the equation itself still holds - only the S < L check rejects
        self.assertEqual(scalar_mult(S + L, B), scalar_mult(S, B))


class TestReplayProtection(unittest.TestCase):
    def test_same_chain_replay_rejected(self):
        sk, pk = eddsa.generate_keypair()
        validate = make_validator({pk.hex(): 100})
        tx = create_transaction("eddsa", sk, pk, "bb" * 32, 30, 0)
        self.assertTrue(validate([tx]))
        self.assertFalse(validate([tx, tx]))                 # replay

    def test_nonce_must_be_sequential(self):
        sk, pk = eddsa.generate_keypair()
        validate = make_validator({pk.hex(): 100})
        tx0 = create_transaction("eddsa", sk, pk, "bb" * 32, 10, 0)
        tx2 = create_transaction("eddsa", sk, pk, "bb" * 32, 10, 2)
        self.assertFalse(validate([tx0, tx2]))               # skipped nonce

    def test_tampered_amount_breaks_signature(self):
        sk, pk = ecdsa_api.generate_keypair()
        tx = create_transaction("ecdsa", sk, pk, "bb" * 32, 10, 0)
        self.assertFalse(verify_transaction(dict(tx, amount=1000)))


class TestEdDSANonceResistance(unittest.TestCase):
    def test_signing_is_deterministic(self):
        sk, pk = eddsa.generate_keypair()
        m = b"pay 10"
        self.assertEqual(eddsa.sign(sk, m), eddsa.sign(sk, m))
        self.assertTrue(eddsa.verify(pk, m, eddsa.sign(sk, m)))

    def test_different_messages_different_signatures(self):
        sk, _ = eddsa.generate_keypair()
        self.assertNotEqual(eddsa.sign(sk, b"m1"), eddsa.sign(sk, b"m2"))


class TestSizes(unittest.TestCase):
    """Sizes asserted here must match the report's benchmark tables."""

    def test_ecdsa_sizes(self):
        sk, pk = ecdsa_api.generate_keypair()
        self.assertEqual((len(sk), len(pk)), (32, 64))
        self.assertEqual(len(ecdsa_api.sign(sk, b"m")), 64)

    def test_eddsa_sizes(self):
        sk, pk = eddsa.generate_keypair()
        self.assertEqual((len(sk), len(pk)), (32, 32))
        self.assertEqual(len(eddsa.sign(sk, b"m")), 64)


class TestBenchmarkSmoke(unittest.TestCase):
    """The benchmark helpers run and return positive timings."""

    def test_timeit_helper(self):
        from analysis.benchmarks.benchmark_signatures import timeit
        mean, median = timeit(lambda: sum(range(1000)), 3)
        self.assertGreater(mean, 0)
        self.assertGreater(median, 0)

    def test_benchmark_scripts_import(self):
        from analysis.benchmarks import benchmark_blockchain
        self.assertTrue(callable(benchmark_blockchain.bench_validation))


if __name__ == "__main__":
    unittest.main()
