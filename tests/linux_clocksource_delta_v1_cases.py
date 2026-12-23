"""Deterministic full-word clocksource-delta cases; no author/interpreter imports."""
import linux_clocksource_delta_v1_reference as reference
EXPORTS = reference.EXPORTS


def selected_cases():
    modulus, maximum, sign = reference.MODULUS, reference.MASK, 1 << 63
    rows, seen = [], set()

    def add(category, arguments):
        arguments = tuple(arguments)
        if arguments not in seen:
            seen.add(arguments)
            rows.append({"id": "clocksource-delta-" + str(len(rows)),
                         "category": category, "entry": EXPORTS[0],
                         "args": list(arguments), "output_index": None})

    edges = (0, 1, 2, sign - 1, sign, sign + 1, maximum - 1, maximum)
    masks = (0, 1, 3, 255, sign - 1, sign, maximum,
             0xAAAAAAAAAAAAAAAA, 0x5555555555555555)
    limits = (0, 1, 2, sign - 1, sign, sign + 1, maximum)
    for now in edges:
        for last in edges:
            for mask in masks:
                for limit in limits:
                    add("full-word-edges", (now, last, mask, limit))
    for bit in range(64):
        point = 1 << bit
        for last in (0, 1, sign - 1, sign, maximum):
            for difference in (0, 1, point - 1, point, (point + 1) % modulus, maximum):
                now = (last + difference) % modulus
                for mask in (point - 1, point, maximum):
                    result = difference & mask
                    for limit in ((result - 1) % modulus, result, (result + 1) % modulus):
                        add("mask-limit-wrap-boundary", (now, last, mask, limit))
    state = 0x243F6A8885A308D3
    for _ in range(2048):
        words = []
        for _ in range(4):
            state = (state * 6364136223846793005 + 1442695040888963407) % modulus
            words.append(state)
        add("deterministic-wide-words", words)
    return rows
