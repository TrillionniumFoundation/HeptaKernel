"""Independent integer/byte model; no HIA author, interpreter or leaf-model imports."""
MODULUS = 1 << 64
U32_MODULUS = 1 << 32
EINVAL = MODULUS - 22
ENTRY = "native_linux_clocksource_elapsed_v1"
EXPORTS = (ENTRY,)

def raw_word(value):
    if type(value) is not int or not 0 <= value < MODULUS:
        raise ValueError("exact raw u64 word")
    return value

def encode(words):
    if type(words) not in (tuple, list) or len(words) != 6:
        raise ValueError("six complete raw words")
    return b"".join(raw_word(value).to_bytes(8, "little") for value in words)

def expected(case):
    if type(case) is not dict or case.get("entry") != ENTRY or case.get("output_index") != 1:
        raise ValueError("exact composition entry")
    values = case.get("args")
    if type(values) not in (tuple, list) or len(values) != 2:
        raise ValueError("two byte views")
    sample, output = values
    if not isinstance(sample, (bytes, bytearray, memoryview)) or not isinstance(output, (bytes, bytearray, memoryview)):
        raise ValueError("resident byte views")
    sample = bytes(sample)
    result = bytearray(output)
    if len(sample) != 48 or len(result) != 8:
        return EINVAL, (sample, result)
    now, last, mask, maximum, raw_mult, raw_shift = (
        int.from_bytes(sample[offset:offset + 8], "little") for offset in range(0, 48, 8))
    shift = raw_shift % U32_MODULUS
    if shift >= 64:
        return EINVAL, (sample, result)
    difference = (now - last) % MODULUS
    cycles = difference & mask
    if cycles > maximum:
        cycles = 0
    wide_product = cycles * (raw_mult % U32_MODULUS)
    value = (wide_product % MODULUS) // (2 ** shift)
    result[:] = value.to_bytes(8, "little")
    return 0, (sample, result)
