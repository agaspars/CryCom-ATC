# Basic arithmetic MPC with a trusted dealer

import secrets
from external.bip340.reference import n


def share(x):
    a = secrets.randbelow(n)
    return a, (x - a) % n


def open_share(x):
    return (x[0] + x[1]) % n


def add(x, y):
    return tuple((a + b) % n for a, b in zip(x, y))


def scale(x, c):
    return tuple(c * a % n for a in x)


def triple():
    u, v = secrets.randbelow(n), secrets.randbelow(n)
    return share(u), share(v), share(u * v)


def multiply(x, y, t):
    u, v, w = t

    d = open_share(add(x, scale(u, -1)))
    e = open_share(add(y, scale(v, -1)))

    # Add the public term once
    return add(add(w, scale(v, d)), add(scale(u, e), (d * e % n, 0)))


def beaver_triple_share(x, y, triple, d, e, first=False):
    _, _, w = triple
    return (w + e * x + d * y - (d * e if first else 0)) % n
