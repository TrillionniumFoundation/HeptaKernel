"""Independent supplied-word Linux software Hamming weight reference.

Each result counts individual selected bits. This oracle does not use the
producer's parallel mask/subtract/add algorithm or any HIA interpreter.
"""
MASK = (1 << 64) - 1
WIDTHS = (8, 16, 32, 64)
EXPORTS = tuple("native_linux_hweight" + str(width) + "_v1" for width in WIDTHS)

def expected(entry, value):
    if type(entry) is not str or entry not in EXPORTS:
        raise ValueError("known exact entry")
    if type(value) is not int or not 0 <= value <= MASK:
        raise ValueError("exact raw u64 carrier")
    width = WIDTHS[EXPORTS.index(entry)]
    count = 0
    for bit in range(width):
        if value & (1 << bit):
            count += 1
    if type(count) is not int or not 0 <= count <= width:
        raise AssertionError("mathematical population-count range")
    return count

def expected_case(case):
    if type(case) is not dict or set(case) != {"label", "entry", "arguments"}:
        raise ValueError("exact source corpus row")
    if type(case["label"]) is not str or not case["label"]:
        raise ValueError("nonempty label")
    args = case["arguments"]
    if type(args) is not tuple or len(args) != 1:
        raise ValueError("one immutable scalar argument")
    return expected(case["entry"], args[0])
