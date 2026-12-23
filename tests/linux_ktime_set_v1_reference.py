"""Independent wide-integer model of Linux ktime_set under its fixed LP64 flags."""
MODULUS = 1 << 64
SIGN = 1 << 63
MASK = MODULUS - 1
MAXIMUM = SIGN - 1
NSEC_PER_SEC = 1000000000
SECONDS_LIMIT = MAXIMUM // NSEC_PER_SEC
EXPORTS = ("native_linux_ktime_set_v1",)


def raw_word(value):
    if type(value) is not int or not 0 <= value < MODULUS:
        raise ValueError("exact raw u64 word required")
    return value


def expected_words(secs, nsecs):
    raw_word(secs)
    raw_word(nsecs)
    signed_secs = int.from_bytes(secs.to_bytes(8, "little"), "little", signed=True)
    if signed_secs >= SECONDS_LIMIT:
        return MAXIMUM
    # A signed cast of nsecs changes this wide sum by a multiple of MODULUS.
    return divmod(signed_secs * NSEC_PER_SEC + nsecs, MODULUS)[1]


def expected(case):
    if case["export"] not in EXPORTS or len(case["args"]) != 2:
        raise ValueError("exact scalar entry/arity")
    return expected_words(*case["args"])
