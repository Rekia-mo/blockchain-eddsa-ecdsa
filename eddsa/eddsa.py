"""Ed25519 signatures (RFC 8032)."""
import hashlib
import secrets

from .curve import p, L, d, B, IDENTITY, inv, add, scalar_mult

SQRT_M1 = pow(2, (p - 1) // 4, p)


def _hash_int(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def encode_point(P):
    x, y = P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def decode_point(data):
    if len(data) != 32:
        return None
    n = int.from_bytes(data, "little")
    sign_bit, y = n >> 255, n & ((1 << 255) - 1)
    if y >= p:
        return None
    x2 = (y*y - 1) * inv(d*y*y + 1) % p
    x = pow(x2, (p + 3) // 8, p)
    if (x*x - x2) % p:
        x = x * SQRT_M1 % p
    if (x*x - x2) % p:
        return None
    if x == 0 and sign_bit:
        return None
    if x & 1 != sign_bit:
        x = p - x
    return (x, y)


def _expand(private_key):
    if len(private_key) != 32:
        raise ValueError("private key must be 32 bytes")
    h = hashlib.sha512(private_key).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_from_private(private_key):
    a, _ = _expand(private_key)
    return encode_point(scalar_mult(a, B))


def generate_keypair():
    private_key = secrets.token_bytes(32)
    return private_key, public_from_private(private_key)


def sign(private_key, message):
    a, prefix = _expand(private_key)
    A = encode_point(scalar_mult(a, B))
    r = _hash_int(prefix + message) % L
    R = encode_point(scalar_mult(r, B))
    k = _hash_int(R + A + message) % L
    S = (r + k * a) % L
    return R + S.to_bytes(32, "little")


def verify(public_key, message, signature):
    if len(signature) != 64:
        return False
    A = decode_point(public_key)
    R = decode_point(signature[:32])
    S = int.from_bytes(signature[32:], "little")
    if A is None or R is None or S >= L:
        return False
    if scalar_mult(8, A) == IDENTITY:
        return False
    k = _hash_int(signature[:32] + public_key + message) % L
    return scalar_mult(S, B) == add(R, scalar_mult(k, A))
