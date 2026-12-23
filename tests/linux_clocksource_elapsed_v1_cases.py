"""Complete parent corpora mapped to a supplied sample; no expected-value evaluation."""
import linux_clocksource_delta_v1_cases as delta_cases
import linux_clocksource_cyc2ns_v1_cases as cyc_cases
ENTRY = "native_linux_clocksource_elapsed_v1"
EXPORTS = (ENTRY,)
MASK = (1 << 64) - 1
INPUT_LENGTHS = (0, 1, 7, 8, 15, 16, 31, 32, 40, 47, 48, 49, 64)
OUTPUT_LENGTHS = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 64)
MULTIPLIERS = (0, 1, 2, (1 << 32) - 1, (1 << 32) + 3, (1 << 63) + 7, MASK)
SHIFTS = (0, 1, 7, 31, 32, 63, 64, (1 << 32) + 1, (1 << 63) + 63, MASK)

def encode(words):
    if len(words) != 6 or any(type(word) is not int or not 0 <= word <= MASK for word in words):
        raise ValueError("six complete words")
    return b"".join(word.to_bytes(8, "little") for word in words)

def row(name, sample, output, origin, parent_id=None):
    return {"id": name, "entry": ENTRY, "args": (bytes(sample), bytearray(output)),
            "output_index": 1, "origin": origin, "parent_id": parent_id}

def selected_cases():
    result = []
    delta = tuple(delta_cases.selected_cases())
    cyc = tuple(cyc_cases.selected_cases())
    if len(delta) != 19900 or len(cyc) != 4964:
        raise ValueError("fixed complete parent corpora")
    for i, old in enumerate(delta):
        words = (*old["args"], MULTIPLIERS[i % len(MULTIPLIERS)], SHIFTS[(i // len(MULTIPLIERS)) % len(SHIFTS)])
        output = bytes((165 + 29 * j + i) & 255 for j in range(8))
        result.append(row("delta/" + old["id"], encode(words), output, "complete-delta-parent", old["id"]))
    for old in cyc:
        cycles, mult, shift, output = old["args"]
        words = (cycles, 0, MASK, MASK, mult, shift)
        result.append(row("cyc/" + old["id"], encode(words), output, "complete-cyc2ns-parent", old["id"]))
    fixed = encode((5, 2, MASK, MASK, 3, 1))
    for n in INPUT_LENGTHS:
        sample = (fixed + bytes(range(64)))[:n]
        for m in OUTPUT_LENGTHS:
            output = bytes((97 + 17 * j) & 255 for j in range(m))
            result.append(row("shape/%d/%d" % (n, m), sample, output, "shape-cross-product"))
    if len(result) != 25059 or len({x["id"] for x in result}) != len(result):
        raise ValueError("complete unique composition corpus")
    return tuple(result)
