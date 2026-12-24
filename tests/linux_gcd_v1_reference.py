"""Independent Euclidean-division oracle for selected Linux unsigned-word gcd values."""

MASK64 = (1 << 64) - 1
EXPORTS = ("native_linux_gcd32_v1", "native_linux_gcd64_v1")
BITS = {EXPORTS[0]: 32, EXPORTS[1]: 64}


def raw_word(value):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("exact unsigned 64-bit integer required")
    return value


def normalize(entry, left, right):
    if type(entry) is not str or entry not in BITS:
        raise ValueError("one exact gcd numeric profile required")
    left, right = raw_word(left), raw_word(right)
    mask = (1 << BITS[entry]) - 1
    return left & mask, right & mask


def expected(entry, left, right):
    """Division/remainder Euclid; independent of the Linux binary-shift body."""
    a, b = normalize(entry, left, right)
    while b:
        a, b = b, a % b
    return a
