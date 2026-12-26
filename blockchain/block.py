import hashlib
import json
from copy import deepcopy
from datetime import datetime, timezone

from .merkle import calculate_merkle_root


class Block:

    def __init__(self, index, transactions, previous_hash):
        if not isinstance(index, int) or isinstance(index, bool) or index < 0:
            raise ValueError("Block index must be a non-negative integer.")
        if not isinstance(transactions, list):
            raise TypeError("Transactions must be a list.")
        if not isinstance(previous_hash, str) or not previous_hash:
            raise ValueError("Previous hash must be a non-empty string.")
        self.index = index
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.transactions = deepcopy(transactions)
        self.merkle_root = calculate_merkle_root(self.transactions)
        self.previous_hash = previous_hash
        self.nonce = 0

    def calculate_hash(self):
        data = {
            "index": self.index,
            "timestamp": self.timestamp,
            "merkle_root": self.merkle_root,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce,
        }
        text = json.dumps(data, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False)
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
