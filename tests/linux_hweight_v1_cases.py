"""Deterministic full-u64 software-Hamming-weight inputs; no expected results."""
MASK = (1 << 64) - 1
WIDTHS = (8, 16, 32, 64)
EXPORTS = tuple("native_linux_hweight" + str(width) + "_v1" for width in WIDTHS)
BOUNDARIES = (
    ("zero", 0),
    ("one", 1),
    ("two", 2),
    ("three", 3),
    ("low_nibble", 15),
    ("low_byte", 255),
    ("bit8", 256),
    ("low_halfword", 65535),
    ("bit16", 65536),
    ("low_word", 4294967295),
    ("bit32", 4294967296),
    ("high_word", 18446744069414584320),
    ("top_bit", 9223372036854775808),
    ("top_and_low", 9223372036854775809),
    ("all", 18446744073709551615),
    ("all_but_top", 9223372036854775807),
    ("alternating_55", 6148914691236517205),
    ("alternating_aa", 12297829382473034410),
    ("nibble_low", 1085102592571150095),
    ("nibble_high", 17361641481138401520),
    ("ascending", 81985529216486895),
    ("descending", 18364758544493064720),
    ("sparse_bytes", 72340172838076673),
    ("high_each_byte", 9259542123273814144),
)
EXPECTED_COUNTS = dict(zip(EXPORTS, (3733, 69013, 3477, 3477)))
EXPECTED_TOTAL = 79700

def selected_cases():
    rows = []
    def add(entry, label, value):
        if type(value) is not int or not 0 <= value <= MASK:
            raise AssertionError("raw corpus u64")
        rows.append({"label": entry + "/" + label, "entry": entry, "arguments": (value,)})
    for width, entry in zip(WIDTHS, EXPORTS):
        for label, value in BOUNDARIES:
            add(entry, "boundary-" + label, value)
        for bit in range(64):
            add(entry, "single-" + str(bit), 1 << bit)
            add(entry, "complement-single-" + str(bit), MASK ^ (1 << bit))
        for bit in range(64):
            add(entry, "adjacent-" + str(bit), (1 << bit) | (1 << ((bit + 1) % 64)))
        for bit in range(1, 64):
            for delta in (-1, 0, 1):
                add(entry, "power-" + str(bit) + "/" + str(delta), (1 << bit) + delta)
        for position in range(8):
            for octet in range(256):
                add(entry, "byte-" + str(position) + "/" + str(octet), octet << (8 * position))
        state = 0x243F6A8885A308D3 ^ width
        for index in range(1024):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK
            add(entry, "lcg-" + str(index), state)
        if width in (8, 16):
            for value in range(1 << width):
                add(entry, "exhaustive-" + str(width) + "/" + str(value), value)
    if len(rows) != EXPECTED_TOTAL or len({row["label"] for row in rows}) != len(rows):
        raise AssertionError("complete corpus count and labels")
    actual = {entry: sum(row["entry"] == entry for row in rows) for entry in EXPORTS}
    if actual != EXPECTED_COUNTS:
        raise AssertionError("per-entry corpus count")
    return rows
