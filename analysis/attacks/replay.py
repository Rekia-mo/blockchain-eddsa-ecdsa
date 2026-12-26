"""Attack 3 - transaction replay: submitting the same signed payment twice.

A valid signature says "I approved THIS payload" - by itself it says
nothing about how many times it may be executed. An attacker who observes
a signed transaction can re-broadcast it verbatim: same bytes, still a
valid signature. Without a defence, Alice pays Bob twice.

Defence in this project (transactions/validation.py): every sender has a
per-account nonce that must increase by exactly 1 per accepted
transaction, and the validator checks it against the whole chain
history, so an exact copy fails on the second submission.

Demonstrations:
  A. replay on the same chain is rejected by the nonce counter
  B. tampering with the amount breaks the signature
  C. honest limitation: a FRESH chain accepts the copy (cross-chain
     replay) - real systems bind a chain id into the signed payload
     (EIP-155 in Ethereum) - see the report's critical analysis

Run:  python analysis/attacks/replay.py
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from blockchain.blockchain import Blockchain
from transactions.transaction import create_transaction, verify_transaction
from transactions.validation import make_validator


def demo_same_chain_replay():
    print("=" * 66)
    print("A. Replay on the same chain")
    print("=" * 66)
    sk, pk = eddsa_keypair()
    chain = Blockchain(difficulty=2, validator=make_validator({pk.hex(): 100}))
    tx = create_transaction("eddsa", sk, pk, "bb" * 32, 30, 0)

    block = chain.add_block([tx])
    print(f"first submission accepted in block {block.index}")
    try:
        chain.add_block([tx])
        print("replay accepted  -> VULNERABLE")
    except ValueError as exc:
        print(f"replay rejected  -> {exc!r}")
    print(f"chain still valid after the attempt : {chain.validate_chain()}")


def demo_tamper():
    print()
    print("=" * 66)
    print("B. Tampering with a replayed transaction")
    print("=" * 66)
    sk, pk = ecdsa_keypair()
    tx = create_transaction("ecdsa", sk, pk, "bb" * 32, 30, 0)
    print(f"honest copy verifies      : {verify_transaction(tx)}")
    print(f"amount 30 -> 3000 verifies: "
          f"{verify_transaction(dict(tx, amount=3000))}")
    print("-> the signature covers every field except itself, so a replayed")
    print("   copy can be submitted, but never edited.")


def demo_cross_chain_replay():
    print()
    print("=" * 66)
    print("C. Cross-chain replay (residual risk)")
    print("=" * 66)
    sk, pk = eddsa_keypair()
    tx = create_transaction("eddsa", sk, pk, "bb" * 32, 30, 0)

    chain1 = Blockchain(difficulty=2, validator=make_validator({pk.hex(): 100}))
    chain1.add_block([tx])

    # a second, independent ledger with the same genesis balance
    chain2 = Blockchain(difficulty=2, validator=make_validator({pk.hex(): 100}))
    try:
        chain2.add_block([tx])
        print("same signed tx accepted on a SECOND independent chain")
        print("-> our payload has no chain id / timestamp, so a signature")
        print("   made on one ledger stays valid on another identical one.")
        print("   Countermeasure (discussed in the report): bind a chain id")
        print("   into the signed bytes, as Ethereum does with EIP-155.")
    except ValueError as exc:
        print(f"cross-chain replay rejected: {exc}")


def eddsa_keypair():
    from eddsa import eddsa
    return eddsa.generate_keypair()


def ecdsa_keypair():
    from ecdsa import api
    return api.generate_keypair()


if __name__ == "__main__":
    demo_same_chain_replay()
    demo_tamper()
    demo_cross_chain_replay()
