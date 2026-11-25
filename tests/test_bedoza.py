from src.bedoza import share, open_share, add, scale, triple, multiply
from external.bip340.reference import n


# Check sharing and opening
def test_sharing():
    for x in [0, 1, 42, n - 1]:
        assert open_share(share(x)) == x


# Add two shared values
def test_addition():
    assert open_share(add(share(12), share(30))) == 42


# Multiply by public constant
def test_scaling():
    assert open_share(scale(share(7), 6)) == 42


# Check Beaver triple multiplication
def test_multiplication():
    for x, y in [(0, 10), (6, 7), (n - 1, n - 1)]:
        assert open_share(multiply(share(x), share(y), triple())) == x * y % n
