"""Closed-form integer model of the selected Linux ktime_add_safe function."""
MODULUS = 1 << 64
SIGN = 1 << 63
MAXIMUM = SIGN - 1
MASK = MODULUS - 1
EXPORTS = ("native_linux_ktime_add_safe_v1",)

def raw_word(value):
    if type(value) is not int or not 0 <= value < MODULUS:
        raise ValueError("exact raw u64 word required")
    return value

def signed(value):
    value = raw_word(value)
    return value if value < SIGN else value - MODULUS

def oracle(entry, arguments):
    if type(entry) is not str or entry not in EXPORTS:
        raise ValueError("unknown export")
    if type(arguments) not in (tuple, list) or len(arguments) != 2:
        raise ValueError("two words required")
    a, b = (signed(value) for value in arguments)
    if a >= 0 and b >= 0:
        return min(a + b, MAXIMUM)
    if a < 0 and b < 0 and a + b < -SIGN:
        return a + b + MODULUS
    return MAXIMUM
