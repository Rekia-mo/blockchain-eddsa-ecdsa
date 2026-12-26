from datetime import datetime

from .block import Block
from .merkle import calculate_merkle_root
from .proof_of_work import mine_block, is_valid_proof, validate_difficulty


class Blockchain:

    def __init__(self, difficulty=3, validator=None):
        validate_difficulty(difficulty)
        self.validator = validator      # f(list_of_transactions) -> bool
        self.chain = []
        self.difficulty = difficulty
        self.create_genesis_block()

    @staticmethod
    def is_valid_hash(value):
        if not isinstance(value, str) or len(value) != 64:
            return False
        try:
            int(value, 16)
            return True
        except ValueError:
            return False

    @staticmethod
    def is_valid_timestamp(timestamp):
        if not isinstance(timestamp, str):
            return False
        try:
            offset = datetime.fromisoformat(timestamp).utcoffset()
        except ValueError:
            return False
        return offset is not None and offset.total_seconds() == 0

    def create_genesis_block(self):
        genesis = Block(index=0, transactions=[], previous_hash="0")
        mine_block(genesis, self.difficulty)
        self.chain.append(genesis)

    def get_latest_block(self):
        if not self.chain:
            raise RuntimeError("The blockchain is empty.")
        return self.chain[-1]

    def _history(self):
        return [tx for block in self.chain for tx in block.transactions]

    def add_block(self, transactions):
        if not isinstance(transactions, list):
            raise TypeError("Transactions must be a list.")
        if not transactions:
            raise ValueError("A new block must contain at least one transaction.")
        if not self.validate_chain():
            raise ValueError("Cannot add a block to an invalid blockchain.")
        if self.validator and not self.validator(self._history() + transactions):
            raise ValueError("Invalid transaction.")
        block = Block(len(self.chain), transactions,
                      self.get_latest_block().calculate_hash())
        mine_block(block, self.difficulty)
        self.chain.append(block)
        return block

    def validate_chain(self):
        try:
            validate_difficulty(self.difficulty)
            if not isinstance(self.chain, list) or not self.chain:
                return False
            for i, block in enumerate(self.chain):
                if not isinstance(block, Block):
                    return False
                if type(block.index) is not int or block.index != i:
                    return False
                if not self.is_valid_timestamp(block.timestamp):
                    return False
                if type(block.nonce) is not int or block.nonce < 0:
                    return False
                if not isinstance(block.transactions, list):
                    return False
                if not all(isinstance(t, dict) for t in block.transactions):
                    return False
                if calculate_merkle_root(block.transactions) != block.merkle_root:
                    return False
                if i == 0:
                    if block.previous_hash != "0" or block.transactions:
                        return False
                else:
                    if not self.is_valid_hash(block.previous_hash):
                        return False
                    if block.previous_hash != self.chain[i - 1].calculate_hash():
                        return False
                if not is_valid_proof(block, self.difficulty):
                    return False
            if self.validator:
                return self.validator(self._history())
            return True
        except (TypeError, ValueError, AttributeError, IndexError, OverflowError):
            return False
