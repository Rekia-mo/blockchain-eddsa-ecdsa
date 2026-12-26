"""Balances and replay protection over the whole transaction history."""
from .transaction import verify_transaction


def make_validator(initial_balances):
    """initial_balances: {public_key_hex: amount}. Returns f(history) -> bool."""
    initial = dict(initial_balances)

    def validate(history):
        balances = dict(initial)
        nonces = {}
        for tx in history:
            if not verify_transaction(tx):
                return False
            sender, receiver, amount = tx["sender"], tx["receiver"], tx["amount"]
            if tx["nonce"] != nonces.get(sender, 0):   # replay or wrong order
                return False
            if balances.get(sender, 0) < amount:       # overspending
                return False
            balances[sender] -= amount
            balances[receiver] = balances.get(receiver, 0) + amount
            nonces[sender] = nonces.get(sender, 0) + 1
        return True

    return validate
