"""Signed transactions. The signature covers every field except itself."""
import json

from ecdsa import api as ecdsa
from eddsa import eddsa

SCHEMES = {"ecdsa": ecdsa, "eddsa": eddsa}
FIELDS = {"scheme", "sender", "receiver", "amount", "nonce", "signature"}


def signing_bytes(tx):
    data = {k: v for k, v in tx.items() if k != "signature"}
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def create_transaction(scheme, private_key, public_key, receiver, amount, nonce):
    """Keys are bytes, receiver is the receiver's public key in hex."""
    tx = {
        "scheme": scheme,
        "sender": public_key.hex(),
        "receiver": receiver,
        "amount": amount,
        "nonce": nonce,
    }
    tx["signature"] = SCHEMES[scheme].sign(private_key, signing_bytes(tx)).hex()
    return tx


def _is_hex(value):
    # only one spelling accepted: lowercase, no spaces
    try:
        return isinstance(value, str) and value != "" and bytes.fromhex(value).hex() == value
    except ValueError:
        return False


def _is_int(value, minimum):
    return type(value) is int and value >= minimum


def verify_transaction(tx):
    """Check the format and the signature (not balances or nonces)."""
    if not isinstance(tx, dict) or set(tx) != FIELDS:
        return False
    if tx["scheme"] not in ("ecdsa", "eddsa"):
        return False
    if not all(_is_hex(tx[f]) for f in ("sender", "receiver", "signature")):
        return False
    if not (_is_int(tx["amount"], 1) and _is_int(tx["nonce"], 0)):
        return False
    return SCHEMES[tx["scheme"]].verify(
        bytes.fromhex(tx["sender"]),
        signing_bytes(tx),
        bytes.fromhex(tx["signature"]),
    )
