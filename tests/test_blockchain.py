import unittest

from blockchain.blockchain import Blockchain
from blockchain.merkle import calculate_merkle_root
from blockchain.proof_of_work import mine_block
from transactions.transaction import create_transaction, SCHEMES
from transactions.validation import make_validator


class TestBlockchain(unittest.TestCase):
    def setUp(self):
        self.chain = Blockchain(difficulty=2)
        self.block = self.chain.add_block([{"id": 1}])

    def test_valid_chain(self):
        self.assertTrue(self.chain.validate_chain())

    def test_tampered_transaction(self):
        self.block.transactions[0]["id"] = 2
        self.assertFalse(self.chain.validate_chain())

    def test_broken_link(self):
        self.block.previous_hash = "0" * 64
        mine_block(self.block, 2)
        self.assertFalse(self.chain.validate_chain())

    def test_merkle_duplicate(self):
        a, b, c = {"id": 1}, {"id": 2}, {"id": 3}
        self.assertNotEqual(calculate_merkle_root([a, b, c]),
                            calculate_merkle_root([a, b, c, c]))

    def test_replay_rejected_by_chain(self):
        sk, pk = SCHEMES["eddsa"].generate_keypair()
        chain = Blockchain(2, make_validator({pk.hex(): 100}))
        tx = create_transaction("eddsa", sk, pk, "ab" * 32, 10, 0)
        chain.add_block([tx])
        with self.assertRaises(ValueError):
            chain.add_block([tx])
        self.assertTrue(chain.validate_chain())
