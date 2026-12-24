"""Finite raw-word LCM corpus; preserve the complete binary-GCD pair domains."""

MASK64 = (1 << 64) - 1
EXPORTS = ("native_linux_lcm32_v1", "native_linux_lcm64_v1", "native_linux_lcm_not_zero32_v1", "native_linux_lcm_not_zero64_v1")
EXPECTED_COUNTS = {EXPORTS[0]: 7216, EXPORTS[1]: 7664,
                   EXPORTS[2]: 7216, EXPORTS[3]: 7664}
EXPECTED_TOTAL = 29760


def boundary_pairs(bits):
    cap = (1 << bits) - 1
    high = 1 << (bits - 1)
    middle = 1 << (bits // 2)
    alternating = cap // 3
    return (
        (0, 0), (0, 1), (1, 0), (1, 1),
        (0, cap), (cap, 0), (cap, cap), (1, cap), (cap, 1),
        (2, cap), (cap, 2), (2, 2), (3, 6), (6, 3), (6, 9), (9, 6),
        (12, 18), (18, 12), (270, 192), (192, 270),
        (high, 0), (0, high), (high, high), (high, 2), (2, high),
        (high, high - 1), (high - 1, high), (high, high + 1), (high + 1, high),
        (cap, cap - 1), (cap - 1, cap), (cap, cap - 2), (cap - 2, cap),
        (cap // 3, cap), (cap, cap // 3), (cap // 5, cap), (cap, cap // 5),
        (middle - 1, cap), (cap, middle - 1),
        (middle, middle << 1), (middle << 1, middle),
        (alternating, cap ^ alternating), (cap ^ alternating, alternating),
        (alternating, alternating), (cap ^ alternating, cap ^ alternating),
        (cap - 3, cap - 7), (cap - 7, cap - 3), (high | 3, high | 5),
    )


def pairs(bits):
    cap = (1 << bits) - 1
    rows = [("boundary", index, a, b) for index, (a, b) in enumerate(boundary_pairs(bits))]
    for a in range(64):
        for b in range(64):
            rows.append(("low6-cartesian", a * 64 + b, a, b))
    for bit in range(bits):
        power = 1 << bit
        values = ((power, 0), (0, power), (power, power),
                  (power, power - 1), (power - 1, power),
                  (power, (power + 1) & cap), ((power + 1) & cap, power),
                  (power, cap), (cap, power), (cap ^ power, power))
        for position, (a, b) in enumerate(values):
            rows.append(("power-neighbors", bit * 10 + position, a, b))
        scaled = (((3 << bit) & cap, (5 << bit) & cap),
                  ((5 << bit) & cap, (3 << bit) & cap),
                  ((7 << bit) & cap, (21 << bit) & cap),
                  ((21 << bit) & cap, (7 << bit) & cap))
        for position, (a, b) in enumerate(scaled):
            rows.append(("common-powers", bit * 4 + position, a, b))
    fibonacci = []
    a, b = 1, 1
    while b <= cap:
        fibonacci.append((a, b))
        a, b = b, a + b
    for index, (a, b) in enumerate(fibonacci[-32:]):
        rows.append(("fibonacci", index * 2, a, b))
        rows.append(("fibonacci", index * 2 + 1, b, a))
    state = 0xD1B54A32D192ED03
    for index in range(2048):
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK64
        a = state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK64
        rows.append(("lcg64", index, a, state))
    for index in range(512):
        low_a = (index * 65537) & 0xffffffff
        low_b = ((index * 17 + 3) * 12345) & 0xffffffff
        high_a = ((index * 0x9E3779B9 + 0x80000001) & 0xffffffff) << 32
        high_b = ((index * 0x85EBCA77 + 0x7FFFFFFF) & 0xffffffff) << 32
        rows.append(("raw-high-alias", index, high_a | low_a, high_b | low_b))
    return rows


def corpus():
    result = []
    for bits, entry in zip((32, 64, 32, 64), EXPORTS):
        profile = pairs(bits)
        if len(profile) != EXPECTED_COUNTS[entry]:
            raise AssertionError("fixed complete pair inventory")
        for group, index, left, right in profile:
            if type(left) is not int or type(right) is not int or not (
                    0 <= left <= MASK64 and 0 <= right <= MASK64):
                raise AssertionError("raw words changed during corpus construction")
            result.append({"id": f"{entry}:{group}:{index}", "entry": entry,
                           "args": (left, right), "output_index": None})
    if len(result) != EXPECTED_TOTAL or len({row["id"] for row in result}) != len(result):
        raise AssertionError("complete unique case identities")
    return result
