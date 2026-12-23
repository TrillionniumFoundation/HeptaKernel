"""Independent integer reference for Linux supplied-value clocksource limits."""
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EINVAL = (1 << 64) - 22
ADJUST = "native_linux_clocksource_max_adjustment_v1"
RAW_DELTA = "native_linux_clocksource_max_raw_delta_v1"
MAX_NSECS = "native_linux_clocks_max_nsecs_v1"
def word(value):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("raw argument must be a u64")
    return value
def expected(case):
    name, args = case["entry"], case["args"]
    if name == ADJUST:
        assert len(args) == 1
        return ((word(args[0]) % (1 << 32)) * 11) // 100, list(args)
    if name == RAW_DELTA:
        assert len(args) == 1
        mask = word(args[0])
        return mask // 2 + mask // 4 + mask // 8, list(args)
    assert name == MAX_NSECS and len(args) == 5
    raw_mult, raw_shift, raw_maxadj, mask = map(word, args[:4])
    before = bytes(args[4])
    after = list(args)
    after[4] = before
    mult, shift, maxadj = (x % (1 << 32) for x in (raw_mult, raw_shift, raw_maxadj))
    divisor = (mult + maxadj) % (1 << 32)
    if len(before) != 16 or shift >= 64 or divisor == 0:
        return EINVAL, after
    cycles = min(MASK64 // divisor, mask)
    effective = (mult - maxadj) % (1 << 32)
    product = (cycles * effective) % (1 << 64)
    nsecs = (product // (1 << shift)) // 2
    after[4] = nsecs.to_bytes(8, "little") + cycles.to_bytes(8, "little")
    return 0, after
