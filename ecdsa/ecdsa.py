"""ECDSA on secp256k1, written from scratch."""
import hashlib
import hmac
import secrets

# curve: y^2 = x^3 + 7 over F_P
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
# point at infinity is None


def inv(x, m):
    return pow(x, -1, m)


def is_on_curve(point):
    if point is None:
        return True
    x, y = point
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 + A) * inv(2 * y1, P) % P
    else:
        slope = (y2 - y1) * inv(x2 - x1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return (x3, y3)


def scalar_mult(k, point):
    result = None
    addend = point
    while k > 0:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def hash_message(message):
    return int.from_bytes(hashlib.sha256(message).digest(), "big")


def rfc6979_nonce(private_key, message, q=None):
    # deterministic k (RFC 6979, HMAC-SHA256); q = curve order, parameterised
    # so the official RFC 6979 test vectors (P-256) can be verified directly
    q = N if q is None else q
    h1 = hashlib.sha256(message).digest()
    x = private_key.to_bytes(32, "big")
    h = (int.from_bytes(h1, "big") % q).to_bytes(32, "big")
    V = b"\x01" * 32
    K = b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 1 <= k < q:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def generate_keypair():
    private_key = secrets.randbelow(N - 1) + 1
    return private_key, scalar_mult(private_key, G)


def sign(private_key, message, k=None, low_s=True):
    # k is only for the attack demos
    e = hash_message(message)
    if k is None:
        k = rfc6979_nonce(private_key, message)
    point = scalar_mult(k, G)
    r = point[0] % N
    s = inv(k, N) * (e + r * private_key) % N
    if r == 0 or s == 0:
        raise ValueError("bad nonce")
    if low_s and s > N // 2:
        s = N - s
    return (r, s)


def verify(public_key, message, signature, require_low_s=True):
    r, s = signature
    if not (1 <= r < N and 1 <= s < N):
        return False
    if require_low_s and s > N // 2:
        return False
    if public_key is None or not is_on_curve(public_key):
        return False
    e = hash_message(message)
    w = inv(s, N)
    X = point_add(scalar_mult(e * w % N, G), scalar_mult(r * w % N, public_key))
    if X is None:
        return False
    return X[0] % N == r
