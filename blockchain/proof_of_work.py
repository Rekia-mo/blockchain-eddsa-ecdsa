def _is_int(value, minimum):
    return isinstance(value, int) and not isinstance(value, bool) and value >= minimum


def validate_difficulty(difficulty):
    if not _is_int(difficulty, 1) or difficulty > 64:
        raise ValueError("Difficulty must be an integer between 1 and 64.")


def validate_max_attempts(max_attempts):
    if not _is_int(max_attempts, 1):
        raise ValueError("Maximum attempts must be a positive integer.")


def mine_block(block, difficulty, max_attempts=None):
    validate_difficulty(difficulty)
    if max_attempts is not None:
        validate_max_attempts(max_attempts)
    if not _is_int(block.nonce, 0):
        raise ValueError("Nonce must be a non-negative integer.")
    target = "0" * difficulty
    attempts = 0
    while max_attempts is None or attempts < max_attempts:
        block_hash = block.calculate_hash()
        attempts += 1
        if block_hash.startswith(target):
            return block_hash
        block.nonce += 1
    raise RuntimeError("Mining failed: maximum number of attempts reached.")


def is_valid_proof(block, difficulty):
    validate_difficulty(difficulty)
    if not _is_int(block.nonce, 0):
        return False
    return block.calculate_hash().startswith("0" * difficulty)
