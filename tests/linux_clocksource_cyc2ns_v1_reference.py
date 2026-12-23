"""Independent wide-integer and byte model for supplied clocksource_cyc2ns values."""
MASK = (1 << 64) - 1
MODULUS = 1 << 64
U32_MODULUS = 1 << 32
EINVAL = MODULUS - 22
EXPORTS = ("native_linux_clocksource_cyc2ns_v1",)

def clone_args(args):
    return tuple(bytearray(value) if isinstance(value, (bytes, bytearray, memoryview)) else value
                 for value in args)

def expected(case):
    if case["entry"] not in EXPORTS or case["output_index"] != 3:
        raise ValueError("one exact supplied-value entry")
    args = clone_args(case["args"])
    if len(args) != 4:
        raise ValueError("three raw scalar words and output")
    cycles, raw_mult, raw_shift, output = args
    if any(type(word) is not int or not 0 <= word < MODULUS
           for word in (cycles, raw_mult, raw_shift)):
        raise ValueError("raw u64 words required")
    if type(output) is not bytearray:
        raise ValueError("mutable output root")
    if len(output) != 8:
        return EINVAL, args
    mult = raw_mult % U32_MODULUS
    shift = raw_shift % U32_MODULUS
    if shift >= 64:
        return EINVAL, args
    wide_product = cycles * mult
    wrapped_product = wide_product % MODULUS
    raw_result = wrapped_product // (2 ** shift)
    output[:] = raw_result.to_bytes(8, "little", signed=False)
    return 0, args

def signed_result(raw):
    if type(raw) is not int or not 0 <= raw < MODULUS:
        raise ValueError("raw result")
    return raw if raw < (1 << 63) else raw - MODULUS
