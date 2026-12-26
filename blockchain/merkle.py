import hashlib
import json


def calculate_transaction_hash(transaction):
    if not isinstance(transaction, dict):
        raise TypeError("Each transaction must be a dictionary.")
    text = json.dumps(transaction, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(b"\x00" + text.encode("utf-8")).digest()


def calculate_merkle_root(transactions):
    if not isinstance(transactions, list):
        raise TypeError("Transactions must be a list.")
    if not transactions:
        return None
    level = [calculate_transaction_hash(t) for t in transactions]
    while len(level) > 1:
        next_level = [
            hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest()
            for i in range(0, len(level) - 1, 2)
        ]
        if len(level) % 2:          # move the unpaired hash up, no duplication
            next_level.append(level[-1])
        level = next_level
    return level[0].hex()
