#!/usr/bin/env python3
"""Independent bounded Linux kstrtoll contract; no HIA/author imports."""
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
EINVAL = (-22) & MASK
ERANGE = (-34) & MASK
MAX_CAPTURE = 4096
EXPORT = "native_linux_kstrtoll_v1"
DIGITS = b"0123456789abcdef"

SIGN = 1 << 63
SIGNED_MAX = SIGN - 1

def digit(character):
    if 48 <= character <= 57:
        return character - 48
    lowered = character | 32
    if 97 <= lowered <= 102:
        return lowered - 87
    return None


def oracle(captured, raw_base, before_output):
    """Return raw status and the complete output, preserving every failure."""
    if type(captured) is not bytes or type(before_output) is not bytes:
        raise TypeError("complete immutable byte roots required")
    if type(raw_base) is not int or not 0 <= raw_base <= MASK:
        raise ValueError("raw unsigned64 base carrier")
    base = raw_base & U32
    if len(before_output) != 8 or not 1 <= len(captured) <= MAX_CAPTURE or base > 16:
        return EINVAL, before_output
    terminator = captured.find(b"\0")
    if terminator < 0:
        return EINVAL, before_output
    token = captured[:terminator]
    negative = token.startswith(b"-")
    if negative:
        token = token[1:]
    elif token.startswith(b"+"):
        token = token[1:]
    if base == 0:
        if token.startswith(b"0"):
            base = (16 if len(token) >= 3 and token[:2].lower() == b"0x"
                    and digit(token[2]) is not None else 8)
        else:
            base = 10
    if base == 16 and token[:2].lower() == b"0x":
        token = token[2:]
    consumed = 0
    for character in token:
        value = digit(character)
        if value is None or value >= base:
            break
        consumed += 1
    if not consumed:
        return EINVAL, before_output
    # Python's arbitrary-precision whole-token conversion is independent of
    # the HIA high/low-limb checked multiply and sticky saturation state.
    magnitude = 0 if base == 1 else int(token[:consumed], base)
    if magnitude > MASK:
        return ERANGE, before_output
    if token[consumed:] not in (b"", b"\n"):
        return EINVAL, before_output
    if magnitude > (SIGN if negative else SIGNED_MAX):
        return ERANGE, before_output
    signed_value = -magnitude if negative else magnitude
    return 0, signed_value.to_bytes(8, "little", signed=True)


def expected(case):
    code, after = oracle(case.captured, case.raw_base, case.output)
    return code, (case.captured, case.raw_base, after)


def clone_args(case):
    return (bytes(case.captured), case.raw_base, bytearray(case.output))
