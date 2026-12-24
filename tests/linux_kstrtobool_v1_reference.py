"""Independent byte-table oracle for pinned Linux kstrtobool prefix semantics."""
MASK = (1 << 64) - 1
EINVAL = (-22) & MASK
EXPORT = "native_linux_kstrtobool_v1"
TRUE_FIRST = frozenset(b"eEyYtT1")
FALSE_FIRST = frozenset(b"dDnNfF0")
SECOND = {ord("n"): 1, ord("N"): 1, ord("f"): 0, ord("F"): 0}


def classify(captured):
    """Return the canonical integer byte, or None; no HIA/parser dependency."""
    if type(captured) is not bytes:
        raise TypeError("captured must be complete bytes")
    if not captured:
        return None
    first = captured[0]
    if first in TRUE_FIRST:
        return 1
    if first in FALSE_FIRST:
        return 0
    if first in (ord("o"), ord("O")) and len(captured) >= 2:
        return SECOND.get(captured[1])
    return None


def oracle(captured, before_output):
    """Explicit view adaptation: one-byte output shape precedes classification."""
    if type(captured) is not bytes or type(before_output) is not bytes:
        raise TypeError("complete immutable byte carriers")
    if len(before_output) != 1:
        return EINVAL, before_output
    value = classify(captured)
    if value is None:
        return EINVAL, before_output
    return 0, bytes((value,))


def clone_args(case):
    if type(case) is not dict or type(case["captured"]) is not bytes or type(case["output"]) is not bytes:
        raise TypeError("exact case and byte carriers")
    return case["captured"], bytearray(case["output"])


def expected(case):
    status, result = oracle(case["captured"], case["output"])
    return status, (case["captured"], result)
