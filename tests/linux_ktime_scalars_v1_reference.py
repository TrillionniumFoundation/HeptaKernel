"""Independent mathematical specification of the selected Linux scalar helpers."""
MODULUS = 1 << 64
MASK = MODULUS - 1
EXPORTS = (
    "native_linux_ktime_to_ns_v1", "native_linux_ns_to_ktime_v1",
    "native_linux_us_to_ktime_v1", "native_linux_ms_to_ktime_v1",
    "native_linux_ktime_add_us_v1", "native_linux_ktime_add_ms_v1",
    "native_linux_ktime_sub_us_v1", "native_linux_ktime_sub_ms_v1",
    "native_linux_ktime_add_unsafe_v1",
)
ARITY = {entry: (1 if index < 4 else 2) for index, entry in enumerate(EXPORTS)}

def raw_word(value):
    if type(value) is not int or not 0 <= value < MODULUS:
        raise ValueError("exact raw u64 required")
    return value

def oracle(entry, arguments):
    if type(entry) is not str or entry not in ARITY:
        raise ValueError("unknown export")
    if type(arguments) not in (list, tuple) or len(arguments) != ARITY[entry]:
        raise ValueError("scalar argument count")
    values = tuple(raw_word(x) for x in arguments)
    if entry in EXPORTS[:2]:
        mathematical = values[0]
    elif entry == EXPORTS[2]:
        mathematical = values[0] * 1000
    elif entry == EXPORTS[3]:
        mathematical = values[0] * 1000000
    elif entry == EXPORTS[4]:
        mathematical = values[0] + values[1] * 1000
    elif entry == EXPORTS[5]:
        mathematical = values[0] + values[1] * 1000000
    elif entry == EXPORTS[6]:
        mathematical = values[0] - values[1] * 1000
    elif entry == EXPORTS[7]:
        mathematical = values[0] - values[1] * 1000000
    else:
        mathematical = values[0] + values[1]
    # Unbounded arithmetic followed by the Euclidean remainder, independent of
    # machine multiplication or the text interpreter's per-instruction masking.
    return divmod(mathematical, MODULUS)[1]
