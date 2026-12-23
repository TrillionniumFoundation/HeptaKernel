"""Deterministic full-word pairs for Linux ktime_set; no authored-code imports."""
import linux_ktime_set_v1_reference as reference
EXPORTS = reference.EXPORTS


def selected_words():
    m, h, b, s = reference.MODULUS, reference.SIGN, reference.NSEC_PER_SEC, reference.SECONDS_LIMIT
    values = {0, 1, 2, 3, m - 1, m - 2, h - 1, h, h + 1}
    for point in (b, 2 * b, s, m - s, h // b, m // b):
        for delta in range(-3, 4):
            values.add((point + delta) % m)
    for bit in range(64):
        for delta in (-1, 0, 1):
            values.add(((1 << bit) + delta) % m)
    state = 0x2C99A6D27B4D
    for _ in range(48):
        state = (state * 6364136223846793005 + 1442695040888963407) % m
        values.add(state)
    return tuple(sorted(values))


def selected_pairs():
    m, h, b, s = reference.MODULUS, reference.SIGN, reference.NSEC_PER_SEC, reference.SECONDS_LIMIT
    words = selected_words()
    seconds = (0, 1, 2, s - 2, s - 1, s, s + 1, h - 1, h, h + 1, m - 2, m - 1)
    nanos = (0, 1, 2, b - 1, b, b + 1, h - 1, h, h + 1, m - 2, m - 1)
    pairs = {(sec, ns) for sec in words for ns in nanos}
    pairs.update((sec, ns) for sec in seconds for ns in words)
    for sec in words:
        # Explicit partners at modular zero, signed boundary, and maximum.
        product = sec * b
        for target in (0, 1, h - 1, h, m - 1):
            pairs.add((sec, (target - product) % m))
    state = 0x6A09E667F3BCC909
    for _ in range(2048):
        state = (state * 2862933555777941757 + 3037000493) % m
        sec = state
        state = (state * 2862933555777941757 + 3037000493) % m
        pairs.add((sec, state))
    return tuple(sorted(pairs))


def selected_cases():
    return [{"id": "ktime-set-" + str(index), "export": EXPORTS[0],
             "args": [sec, ns], "output_index": None}
            for index, (sec, ns) in enumerate(selected_pairs())]
