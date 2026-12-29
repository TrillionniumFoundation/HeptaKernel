# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer oracle and reproducible raw-u64 int_pow inputs."""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
SEED = 0x4845505441494E54


def _u64(value, name):
    if type(value) is not int:
        raise TypeError(name + " must be an integer word")
    if not 0 <= value <= MASK64:
        raise ValueError(name + " is outside the u64 input domain")
    return value


def expected(base, raw_exp):
    """Only this oracle projects the original unsigned-int argument."""
    return pow(_u64(base, "base"), _u64(raw_exp, "raw_exp") & MASK32, 1 << 64)


def controls():
    """Literal witnesses for the three specified incorrect providers."""
    return [
        {"id": "control/initial-zero", "family": "incorrect-witness",
         "variant": "initial-zero", "base": 0, "exponent": 0, "wrong_result": 0},
        {"id": "control/no-exp-mask", "family": "incorrect-witness",
         "variant": "no-exp-mask", "base": 2, "exponent": (1 << 32) + 1,
         "wrong_result": 0},
        {"id": "control/multiply-add", "family": "incorrect-witness",
         "variant": "multiply-add", "base": 2, "exponent": 1, "wrong_result": 3},
    ]


def _words():
    """Specified SplitMix64 stream; no external random-state dependency."""
    state = SEED
    while True:
        state = (state + 0x9E3779B97F4A7C15) & MASK64
        word = ((state ^ (state >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        word = ((word ^ (word >> 27)) * 0x94D049BB133111EB) & MASK64
        yield word ^ (word >> 31)


def cases():
    """A finite campaign, deduplicated by both original 64-bit words."""
    rows, seen = [], set()

    def add(family, base, exponent):
        base, exponent = _u64(base, "base"), _u64(exponent, "exponent")
        pair = (base, exponent)
        if pair not in seen:
            seen.add(pair)
            rows.append({"id": family + "/" + str(len(rows)).zfill(5),
                         "base": base, "exponent": exponent, "family": family})

    for row in controls():
        add("witness", row["base"], row["exponent"])
    for base in range(16):
        for exponent in range(16):
            add("small-exhaustive", base, exponent)

    bases = (0, 1, 2, 3, 5, 1 << 32, 1 << 63, MASK64)
    lows = (0, 1, 2, 3, 31, 32, 63, 64,
            (1 << 31) - 1, 1 << 31, MASK32 - 1, MASK32)
    for base in bases:
        for low in lows:
            for high in (0, 1, 0x80000000, MASK32):
                add("same-low32-different-high32", base, (high << 32) | low)
        for bit in range(64):
            add("every-raw-exponent-bit", base, 1 << bit)

    # (2**bit)**exp first becomes zero modulo 2**64 at ceil(64 / bit).
    for bit in range(1, 64):
        threshold = (64 + bit - 1) // bit
        for low in (threshold - 1, threshold, threshold + 1):
            for high in (0, 1, MASK32):
                add("power-of-two-overflow-threshold",
                    1 << bit, (high << 32) | low)

    words = _words()
    for _ in range(512):
        add("random-u64", next(words), next(words))
    for _ in range(512):
        add("random-odd-base", next(words) | 1, next(words))
    for _ in range(256):
        base, high, low = next(words), next(words) & MASK32, next(words) & 127
        add("random-small-low-exponent", base, (high << 32) | low)
    for _ in range(128):
        base, low = next(words), next(words) & MASK32
        high = (next(words) & MASK32) or 1
        add("random-upper32-pair", base, low)
        add("random-upper32-pair", base, (high << 32) | low)
    return rows
