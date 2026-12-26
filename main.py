from blockchain.blockchain import Blockchain
from transactions.transaction import SCHEMES, create_transaction
from transactions.validation import make_validator

personA_sk, personA_pk = SCHEMES["ecdsa"].generate_keypair()
personB_sk, personB_pk = SCHEMES["eddsa"].generate_keypair()

chain = Blockchain(difficulty=3, validator=make_validator({personA_pk.hex(): 100}))
chain.add_block([create_transaction("ecdsa", personA_sk, personA_pk, personB_pk.hex(), 30, 0)])
chain.add_block([create_transaction("eddsa", personB_sk, personB_pk, personA_pk.hex(), 5, 0)])

for block in chain.chain:
    print(block.index, block.calculate_hash(), len(block.transactions), "tx")
print("Chain valid:", chain.validate_chain())
