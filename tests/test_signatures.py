import unittest

from ecdsa import ecdsa as ec
from eddsa import eddsa


class TestECDSA(unittest.TestCase):
    def test_known_vector(self):
        r, s = ec.sign(1, b"Satoshi Nakamoto")
        self.assertEqual(r, 0x934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8)
        self.assertEqual(s, 0x2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5)

    def test_sign_verify(self):
        d, Q = ec.generate_keypair()
        r, s = ec.sign(d, b"pay 10")
        self.assertTrue(ec.verify(Q, b"pay 10", (r, s)))
        self.assertFalse(ec.verify(Q, b"pay 11", (r, s)))
        self.assertFalse(ec.verify(Q, b"pay 10", (r, ec.N - s)))   # low-s


class TestEdDSA(unittest.TestCase):
    def test_rfc8032_vector_1(self):
        sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertEqual(eddsa.public_from_private(sk), pk)
        self.assertEqual(eddsa.sign(sk, b""), sig)
        self.assertTrue(eddsa.verify(pk, b"", sig))
