"""Independent wide-integer LCM oracle for selected Linux unsigned-word profiles."""

MASK64 = (1 << 64) - 1
EXPORTS = ("native_linux_lcm32_v1","native_linux_lcm64_v1","native_linux_lcm_not_zero32_v1","native_linux_lcm_not_zero64_v1",)
BITS = {EXPORTS[0]: 32, EXPORTS[1]: 64, EXPORTS[2]: 32, EXPORTS[3]: 64}
NOT_ZERO = frozenset(EXPORTS[2:])


def raw_word(value):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("exact unsigned 64-bit integer required")
    return value


def normalize(entry, left, right):
    if type(entry) is not str or entry not in BITS:
        raise ValueError("one exact LCM numeric profile required")
    left, right = raw_word(left), raw_word(right)
    mask = (1 << BITS[entry]) - 1
    return left & mask, right & mask, mask


def expected(entry, left, right):
    """Wide product divided by independent Euclid, then selected-width modulo."""
    a, b, mask = normalize(entry, left, right)
    x, y = a, b
    while y:
        x, y = y, x % y
    result = 0 if x == 0 else ((a * b) // x) & mask
    if entry in NOT_ZERO and result == 0:
        return b if b else a
    return result
