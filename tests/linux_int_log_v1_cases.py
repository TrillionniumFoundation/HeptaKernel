# SPDX-License-Identifier: GPL-2.0-only
"""Exact fixed-source integer interpolation and bounded deterministic cases."""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
FUNCTIONS = ("intlog2", "intlog10")
SEED = 0x48455054414C4F47
SOURCE_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
TABLE_SOURCE_SHA256 = "2274ba331cd66c9e1b2de189f7d94737b8daf9c955050b447a2e99baf5dabf9c"
KUNIT_SOURCE_SHA256 = "e46b0c7fdcb808d55ceccc14d3c25c0932ce5dc528b16532ad36d0a3f7a0f071"

# Exact unsigned-short values from the locked original, never float logarithms.
LOG_TABLE = (
    0x0000, 0x0171, 0x02e0, 0x044e, 0x05ba, 0x0725, 0x088e, 0x09f7,
    0x0b5d, 0x0cc3, 0x0e27, 0x0f8a, 0x10eb, 0x124b, 0x13aa, 0x1508,
    0x1664, 0x17bf, 0x1919, 0x1a71, 0x1bc8, 0x1d1e, 0x1e73, 0x1fc6,
    0x2119, 0x226a, 0x23ba, 0x2508, 0x2656, 0x27a2, 0x28ed, 0x2a37,
    0x2b80, 0x2cc8, 0x2e0f, 0x2f54, 0x3098, 0x31dc, 0x331e, 0x345f,
    0x359f, 0x36de, 0x381b, 0x3958, 0x3a94, 0x3bce, 0x3d08, 0x3e41,
    0x3f78, 0x40af, 0x41e4, 0x4319, 0x444c, 0x457f, 0x46b0, 0x47e1,
    0x4910, 0x4a3f, 0x4b6c, 0x4c99, 0x4dc5, 0x4eef, 0x5019, 0x5142,
    0x526a, 0x5391, 0x54b7, 0x55dc, 0x5700, 0x5824, 0x5946, 0x5a68,
    0x5b89, 0x5ca8, 0x5dc7, 0x5ee5, 0x6003, 0x611f, 0x623a, 0x6355,
    0x646f, 0x6588, 0x66a0, 0x67b7, 0x68ce, 0x69e4, 0x6af8, 0x6c0c,
    0x6d20, 0x6e32, 0x6f44, 0x7055, 0x7165, 0x7274, 0x7383, 0x7490,
    0x759d, 0x76aa, 0x77b5, 0x78c0, 0x79ca, 0x7ad3, 0x7bdb, 0x7ce3,
    0x7dea, 0x7ef0, 0x7ff6, 0x80fb, 0x81ff, 0x8302, 0x8405, 0x8507,
    0x8608, 0x8709, 0x8809, 0x8908, 0x8a06, 0x8b04, 0x8c01, 0x8cfe,
    0x8dfa, 0x8ef5, 0x8fef, 0x90e9, 0x91e2, 0x92db, 0x93d2, 0x94ca,
    0x95c0, 0x96b6, 0x97ab, 0x98a0, 0x9994, 0x9a87, 0x9b7a, 0x9c6c,
    0x9d5e, 0x9e4f, 0x9f3f, 0xa02e, 0xa11e, 0xa20c, 0xa2fa, 0xa3e7,
    0xa4d4, 0xa5c0, 0xa6ab, 0xa796, 0xa881, 0xa96a, 0xaa53, 0xab3c,
    0xac24, 0xad0c, 0xadf2, 0xaed9, 0xafbe, 0xb0a4, 0xb188, 0xb26c,
    0xb350, 0xb433, 0xb515, 0xb5f7, 0xb6d9, 0xb7ba, 0xb89a, 0xb97a,
    0xba59, 0xbb38, 0xbc16, 0xbcf4, 0xbdd1, 0xbead, 0xbf8a, 0xc065,
    0xc140, 0xc21b, 0xc2f5, 0xc3cf, 0xc4a8, 0xc580, 0xc658, 0xc730,
    0xc807, 0xc8de, 0xc9b4, 0xca8a, 0xcb5f, 0xcc34, 0xcd08, 0xcddc,
    0xceaf, 0xcf82, 0xd054, 0xd126, 0xd1f7, 0xd2c8, 0xd399, 0xd469,
    0xd538, 0xd607, 0xd6d6, 0xd7a4, 0xd872, 0xd93f, 0xda0c, 0xdad9,
    0xdba5, 0xdc70, 0xdd3b, 0xde06, 0xded0, 0xdf9a, 0xe063, 0xe12c,
    0xe1f5, 0xe2bd, 0xe385, 0xe44c, 0xe513, 0xe5d9, 0xe69f, 0xe765,
    0xe82a, 0xe8ef, 0xe9b3, 0xea77, 0xeb3b, 0xebfe, 0xecc1, 0xed83,
    0xee45, 0xef06, 0xefc8, 0xf088, 0xf149, 0xf209, 0xf2c8, 0xf387,
    0xf446, 0xf505, 0xf5c3, 0xf680, 0xf73e, 0xf7fb, 0xf8b7, 0xf973,
    0xfa2f, 0xfaea, 0xfba5, 0xfc60, 0xfd1a, 0xfdd4, 0xfe8e, 0xff47,
)

# Original KUnit values are numeric low words; zero separately requests a warning.
KUNIT_VECTORS = (
    ("intlog2", 0, 0, "Log base 2 of 0"),
    ("intlog2", 1, 0, "Log base 2 of 1"),
    ("intlog2", 2, 16777216, "Log base 2 of 2"),
    ("intlog2", 3, 26591232, "Log base 2 of 3"),
    ("intlog2", 4, 33554432, "Log base 2 of 4"),
    ("intlog2", 8, 50331648, "Log base 2 of 8"),
    ("intlog2", 16, 67108864, "Log base 2 of 16"),
    ("intlog2", 32, 83886080, "Log base 2 of 32"),
    ("intlog2", 4294967295, 536870911, "Log base 2 of MAX"),
    ("intlog10", 0, 0, "Log base 10 of 0"),
    ("intlog10", 1, 0, "Log base 10 of 1"),
    ("intlog10", 6, 13055203, "Log base 10 of 6"),
    ("intlog10", 10, 16777225, "Log base 10 of 10"),
    ("intlog10", 100, 33554450, "Log base 10 of 100"),
    ("intlog10", 1000, 50331675, "Log base 10 of 1000"),
    ("intlog10", 10000, 67108862, "Log base 10 of 10000"),
    ("intlog10", 4294967295, 161614247, "Log base 10 of MAX"),
)


def _u64(value):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("raw_value must be an unsigned 64-bit integer")
    return value


def expected(function, raw_value):
    if function not in FUNCTIONS:
        raise ValueError("unknown integer-logarithm function")
    selected = _u64(raw_value) & MASK32
    if selected == 0:
        return 1 << 32
    exponent = selected.bit_length() - 1
    normalized = selected << (31 - exponent)
    index, fraction = divmod(normalized, 1 << 23)
    index %= 256
    increment = (LOG_TABLE[(index + 1) % 256] - LOG_TABLE[index]) % (1 << 16)
    binary = (exponent * (1 << 24) + LOG_TABLE[index] * 256
              + (fraction * increment) // (1 << 15))
    if function == "intlog2":
        return binary
    return (binary * 646456993) // (1 << 31)


def _random_u64():
    state = SEED
    while True:
        state = (state + 0x9E3779B97F4A7C15) & MASK64
        word = ((state ^ (state >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        word = ((word ^ (word >> 27)) * 0x94D049BB133111EB) & MASK64
        yield word ^ (word >> 31)


def controls():
    return [
        {"id": "control/zero-warning-dropped", "family": "incorrect-witness",
         "function": "intlog2", "raw_value": 0,
         "variant": "zero-warning-dropped", "wrong_result": 0},
        {"id": "control/interpolation-dropped", "family": "incorrect-witness",
         "function": "intlog2", "raw_value": 513,
         "variant": "interpolation-dropped", "wrong_result": 150994944},
        {"id": "control/decimal-scale-wrong", "family": "incorrect-witness",
         "function": "intlog10", "raw_value": 5,
         "variant": "decimal-scale-wrong", "wrong_result": 11726779},
    ]


def cases():
    rows = []
    seen = set()

    def add(function, raw_value, family):
        raw_value = _u64(raw_value)
        key = (function, raw_value)
        if key in seen:
            return
        seen.add(key)
        rows.append({"id": family + "/" + str(len(rows)).zfill(5),
                     "family": family, "function": function,
                     "raw_value": raw_value})

    def both(raw_value, family):
        for function in FUNCTIONS:
            add(function, raw_value, family)

    for function, raw_value, _, _ in KUNIT_VECTORS:
        add(function, raw_value, "upstream-kunit")
    for row in controls():
        add(row["function"], row["raw_value"], "incorrect-witness")
    for high in (1, 0x80000000, MASK32):
        both(high << 32, "zero-with-upper32")
    for raw_value in range(256):
        both(raw_value, "small-domain")
    for bit in range(32):
        for delta in (-1, 0, 1):
            raw_value = (1 << bit) + delta
            if 0 <= raw_value <= MASK32:
                both(raw_value, "power-of-two-neighbors")
    for bit in range(64):
        both(1 << bit, "every-raw-input-bit")
    for index in range(256):
        both(256 + index, "all-table-indices-small-scale")
        for fraction in (0, 1, 1 << 22, (1 << 23) - 2, (1 << 23) - 1):
            both((1 << 31) + (index << 23) + fraction,
                 "all-table-indices-interpolation")
    selected_lows = (0, 1, 2, 3, 5, 6, 9, 10, 255, 256, 511, 512, 513,
                     65535, 65536, 0x7FFFFFFF, 0x80000000, MASK32)
    for low in selected_lows:
        for high in (0, 1, 0x80000000, MASK32):
            both((high << 32) | low, "same-low32-different-upper32")
    for index in (0, 1, 127, 128, 254, 255):
        for fraction in (0, 1, (1 << 23) - 1):
            low = (1 << 31) + (index << 23) + fraction
            for high in (1, 0x80000000, MASK32):
                both((high << 32) | low, "table-endpoint-upper32-projection")
    stream = _random_u64()
    for _ in range(512):
        both(next(stream), "random-u64")
    for _ in range(128):
        low = next(stream) & MASK32
        high = (next(stream) >> 32) | 1
        both(low, "random-upper32-pair")
        both((high << 32) | low, "random-upper32-pair")
    return rows
