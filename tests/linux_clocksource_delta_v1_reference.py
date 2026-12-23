"""Independent wide-integer model of the fixed Linux clocksource_delta."""
MODULUS = 1 << 64
MASK = MODULUS - 1
EXPORTS = ("native_linux_clocksource_delta_v1",)


def raw_word(value):
    if type(value) is not int or not 0 <= value < MODULUS:
        raise ValueError("exact raw u64 word required")
    return value


def expected_words(now, last, mask, max_delta):
    for word in (now, last, mask, max_delta):
        raw_word(word)
    # Python's arbitrary-width remainder establishes unsigned subtraction first.
    difference = divmod(now - last, MODULUS)[1]
    admitted = difference & mask
    return admitted if admitted <= max_delta else 0


def expected(case):
    if type(case) is not dict or case.get("entry") not in EXPORTS:
        raise ValueError("exact clocksource delta entry")
    arguments = case.get("args")
    if type(arguments) not in (list, tuple) or len(arguments) != 4:
        raise ValueError("four complete raw words required")
    if case.get("output_index", 0) is not None:
        raise ValueError("scalar return has no output view")
    return expected_words(*arguments), list(arguments)
