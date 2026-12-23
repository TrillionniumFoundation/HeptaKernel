"""Deterministic input corpus; no author, HIA interpreter or expected-value imports."""
MASK = (1 << 64) - 1
ENTRY = "native_linux_clocksource_cyc2ns_v1"
BASE_CYCLES = (0, 1, 2, (1 << 32) - 1, 1 << 32, (1 << 63) - 1, 1 << 63, MASK)
BASE_MULTS = (0, 1, 2, (1 << 31) - 1, 1 << 31, (1 << 32) - 1)
HIGH_PARTS = (0, 1 << 32, 1 << 63, ((1 << 32) - 1) << 32)
LENGTHS = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 64)

def row(name, cycles, mult, shift, *, length=8, fill=165, origin):
    return {"id": name, "entry": ENTRY,
            "args": (cycles, mult, shift, bytearray(((fill + 29 * i) & 255) for i in range(length))),
            "output_index": 3, "origin": origin}

def selected_cases():
    result = []
    for ci, cycles in enumerate(BASE_CYCLES):
        for mi, mult in enumerate(BASE_MULTS):
            for shift in range(64):
                result.append(row("all-shifts-%02d-%02d-%02d" % (ci, mi, shift),
                                  cycles, mult, shift, origin="edge-cycles-mults-every-admitted-shift"))
    for ci, cycles in enumerate((0, 1, 1 << 63, MASK)):
        for mi, mult in enumerate((0, 1, 2, (1 << 32) - 1)):
            for shift in (0, 1, 31, 32, 63):
                for hi, high_mult in enumerate(HIGH_PARTS):
                    for hj, high_shift in enumerate(HIGH_PARTS):
                        if hi == hj == 0:
                            continue
                        result.append(row("high32-%d-%d-%d-%d-%d" % (ci, mi, shift, hi, hj),
                                          cycles, mult + high_mult, shift + high_shift,
                                          origin="u32-parameter-high32-alias"))
    shape_shifts = (0, 63, 64, MASK, 1 << 32, (1 << 32) + 63)
    for length in LENGTHS:
        for si, shift in enumerate(shape_shifts):
            for fill in (0, 165):
                result.append(row("shape-%02d-%d-%d" % (length, si, fill),
                                  MASK, (1 << 32) + 3, shift, length=length, fill=fill,
                                  origin="complete-shape-and-admission-order"))
    state = 0x91E10DA5C79E7B1D
    for index in range(512):
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        cycles = state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        raw_mult = state
        state = (state * 6364136223846793005 + 1442695040888963407) & MASK
        raw_shift = (state & 0xffffffff00000000) | (index % 70)
        result.append(row("generated-%03d" % index, cycles, raw_mult, raw_shift,
                          origin="deterministic-raw-u64-inputs"))
    if len(result) != 4964 or len({item["id"] for item in result}) != len(result):
        raise ValueError("exact unique bounded corpus")
    return tuple(result)
