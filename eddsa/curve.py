"""Edwards curve arithmetic for Ed25519."""
p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493


def inv(x):
    return pow(x, -1, p)


# -x^2 + y^2 = 1 + d*x^2*y^2
d = -121665 * inv(121666) % p
IDENTITY = (0, 1)


def is_on_curve(P):
    x, y = P
    return (-x*x + y*y - 1 - d*x*x*y*y) % p == 0


def add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    t = d * x1 * x2 * y1 * y2 % p
    x3 = (x1*y2 + y1*x2) * inv(1 + t) % p
    y3 = (y1*y2 + x1*x2) * inv(1 - t) % p
    return (x3, y3)


def scalar_mult(k, P):
    R = IDENTITY
    while k > 0:
        if k & 1:
            R = add(R, P)
        P = add(P, P)
        k >>= 1
    return R


B = (
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
)
