"""Bytes interface, same as EdDSA."""
from . import ecdsa as ec


def _b(n):
    return n.to_bytes(32, "big")


def _i(b):
    return int.from_bytes(b, "big")


def generate_keypair():
    d, Q = ec.generate_keypair()
    return _b(d), _b(Q[0]) + _b(Q[1])


def sign(private_key, message):
    r, s = ec.sign(_i(private_key), message)
    return _b(r) + _b(s)


def verify(public_key, message, signature):
    if len(public_key) != 64 or len(signature) != 64:
        return False
    Q = (_i(public_key[:32]), _i(public_key[32:]))
    return ec.verify(Q, message, (_i(signature[:32]), _i(signature[32:])))
