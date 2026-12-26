import unittest

from transactions.transaction import SCHEMES, create_transaction, verify_transaction
from transactions.validation import make_validator


class TestTransactions(unittest.TestCase):
    def test_both_schemes(self):
        for name, scheme in SCHEMES.items():
            with self.subTest(name):
                sk, pk = scheme.generate_keypair()
                receiver = scheme.generate_keypair()[1].hex()
                tx = create_transaction(name, sk, pk, receiver, 10, 0)
                check = make_validator({pk.hex(): 15})

                self.assertTrue(check([tx]))
                self.assertFalse(verify_transaction({**tx, "amount": 11}))  # tampering
                self.assertFalse(check([tx, tx]))                            # replay
                tx2 = create_transaction(name, sk, pk, receiver, 10, 1)
                self.assertFalse(check([tx, tx2]))                           # overspending


if __name__ == "__main__":
    unittest.main()
