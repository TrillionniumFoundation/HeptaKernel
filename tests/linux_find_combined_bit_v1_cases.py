"""Independent bit model, deterministic corpus, and targeted incorrect searches."""
from __future__ import annotations

from itertools import product
import random

MASK = (1 << 64) - 1
INVALID = MASK - 255
MAX_EXTENT = (1 << 63) - 1
WIDTHS = (32, 64)
OPERATIONS = ("and", "andnot")


def scalar(value):
    if type(value) is not int or not 0 <= value <= MASK:
        raise ValueError("An exact unsigned 64-bit scalar is required")
    return value


def shape(width, left_extent, right_extent, nbits, offset):
    if type(width) is not int or width not in WIDTHS:
        raise ValueError("Unsupported word layout")
    for value in (left_extent, right_extent, nbits, offset):
        scalar(value)
    needed = ((nbits + width - 1) // width) * (width // 8)
    if max(left_extent, right_extent) > MAX_EXTENT or min(left_extent, right_extent) < needed:
        return INVALID
    return nbits if offset >= nbits else None


def model(width, operation, lhs, rhs, nbits, offset, label=""):
    if operation not in OPERATIONS or type(lhs) is not bytes or type(rhs) is not bytes:
        raise ValueError("Known operation and immutable byte views are required")
    answer = shape(width, len(lhs), len(rhs), nbits, offset)
    if answer is not None:
        return answer
    for position in range(offset, nbits):
        byte, bit = divmod(position, 8)
        left = (lhs[byte] // (2 ** bit)) % 2
        right = (rhs[byte] // (2 ** bit)) % 2
        if left == 1 and right == (1 if operation == "and" else 0):
            return position
    return nbits


def oracle_eligible(case):
    width, operation, lhs, rhs, nbits, offset, label = case
    return (shape(width, len(lhs), len(rhs), nbits, offset) != INVALID
            and max(nbits, offset) < (1 << width))


def extent(width, nbits):
    return ((nbits + width - 1) // width) * (width // 8)


def singleton(size, bit):
    value = bytearray(size)
    if 0 <= bit < size * 8:
        value[bit // 8] = 1 << (bit % 8)
    return bytes(value)


def cases():
    for width, operation in product(WIDTHS, OPERATIONS):
        unit = width // 8
        for left, right, nbits, offset in product(range(16), range(16), range(5), range(6)):
            yield (width, operation, bytes([left]) + bytes(unit - 1),
                   bytes([right]) + bytes(unit - 1), nbits, offset, "exhaustive-four-bit-truth-table")
        for nbits in range(2 * width + 2):
            size = extent(width, nbits)
            for offset in range(nbits + 2):
                choice = (nbits + offset) % 4
                if choice == 0:
                    lhs = bytes(size)
                    rhs = bytes([255]) * size
                elif choice == 1:
                    lhs = bytes([255]) * size
                    rhs = bytes([255 if operation == "and" else 0]) * size
                elif choice == 2:
                    lhs = bytes([0x96, 0x69]) * (size // 2)
                    rhs = bytes([0x3C, 0xC3]) * (size // 2)
                else:
                    lhs = singleton(size, nbits)
                    rhs = bytes([255 if operation == "and" else 0]) * size
                yield width, operation, lhs, rhs, nbits, offset, "every-size-and-offset-through-two-words"
        size = 3 * unit
        for bit in range(3 * width):
            lhs = singleton(size, bit)
            rhs = bytes([255 if operation == "and" else 0]) * size
            for nbits in sorted({bit, bit + 1, 3 * width}):
                for offset in sorted({max(0, bit - 1), bit, bit + 1, nbits, MASK}):
                    yield width, operation, lhs, rhs, nbits, offset, "every-singleton-bit-and-adjacent-boundary"
        for nbits in (0, 1, 7, 8, 9, width - 1, width, width + 1, 2 * width - 1, 2 * width + 1):
            needed = extent(width, nbits)
            for short in range(needed):
                for left_short in (True, False):
                    lengths = (short, needed) if left_short else (needed, short)
                    for offset in (0, nbits, MASK):
                        yield (width, operation, bytes([255]) * lengths[0], bytes(lengths[1]),
                               nbits, offset, "independent-short-word-capacity")
            for extra_left, extra_right in product((0, 1, unit - 1, unit + 1), repeat=2):
                for offset in (0, max(0, nbits - 1), nbits, MASK):
                    lhs = bytes(needed) + bytes([255]) * extra_left
                    rhs = bytes([255 if operation == "and" else 0]) * (needed + extra_right)
                    yield width, operation, lhs, rhs, nbits, offset, "extra-bytes-and-words-never-searched"
        for nbits, offset in product((1, 32, 64, 65, 1 << 32, (1 << 63) - 1, 1 << 63, MASK - 1, MASK),
                                    (0, 1, 31, 32, 63, 64, (1 << 32) + 1, 1 << 63, MASK - 1, MASK)):
            yield width, operation, bytes([255]) * 16, bytes(16), nbits, offset, "full-u64-count-and-offset"
        rng = random.Random(0xCB170000 + width + (operation == "andnot"))
        for index in range(2048):
            nbits = rng.randrange(8 * width + 1)
            needed = extent(width, nbits)
            lengths = [max(0, needed + rng.randrange(-unit, unit + 2)) for unused in range(2)]
            lhs, rhs = (bytes(rng.getrandbits(8) for unused in range(length)) for length in lengths)
            offset = rng.choice((rng.randrange(nbits + width + 1), 0, nbits, MASK, (1 << 32) + index))
            yield width, operation, lhs, rhs, nbits, offset, "seeded-random"


def protected_cases():
    for width, operation in product(WIDTHS, OPERATIONS):
        for nbits in (0, 1, 7, 8, 9, width - 1, width, width + 1, 2 * width - 1, 2 * width + 1):
            needed = extent(width, nbits)
            for mode in ("empty", "last", "tail", "dense"):
                lhs = (bytes(needed) if mode == "empty" else singleton(needed, nbits - 1)
                       if mode == "last" else singleton(needed, nbits)
                       if mode == "tail" else bytes([255]) * needed)
                rhs = bytes([255 if operation == "and" else 0]) * needed
                for offset in sorted({0, min(7, nbits), min(8, nbits), max(0, nbits - 1), nbits, MASK}):
                    yield width, operation, lhs, rhs, nbits, offset, "guard-end-" + mode


def alias_cases():
    for width, operation in product(WIDTHS, OPERATIONS):
        unit = width // 8
        payload = bytes((index * 73 + 19) % 256 for index in range(5 * unit + 3))
        for left, right in ((0, 0), (0, 1), (1, 0), (0, unit), (unit, 0), (1, 3), (3, 1)):
            for nbits in (1, width - 1, width, width + 1, 2 * width + 1):
                for offset in sorted({0, nbits // 2, nbits - 1, nbits, MASK}):
                    yield dict(width=width, operation=operation, payload=payload, left=left, right=right,
                               nbits=nbits, offset=offset)


def pointer_cases():
    for width, operation in product(WIDTHS, OPERATIONS):
        unit = width // 8
        counts = (0, 1, width - 1, width, width + 1, 1 << 32, (1 << 63) - 1, 1 << 63, INVALID, MASK - 1, MASK)
        for nbits in counts:
            needed = extent(width, nbits)
            lengths = {(0, 0), (unit - 1, unit), (unit, unit - 1), (MASK, unit),
                       (unit, MASK), (MAX_EXTENT + 1, MAX_EXTENT + 1), (needed, needed),
                       (max(0, needed - 1), needed), (needed, max(0, needed - 1))}
            for left, right in sorted(lengths):
                for offset in sorted({0, nbits, MASK}):
                    result = shape(width, left, right, nbits, offset)
                    if result is not None:
                        yield dict(width=width, operation=operation, lengths=[left, right],
                                   nbits=nbits, offset=offset, result=result)


def skipped_prefix_cases(page):
    for width, operation in product(WIDTHS, OPERATIONS):
        unit = width // 8
        for bit in (0, 1, 7, width - 1):
            lhs = singleton(unit, bit)
            rhs = bytes([255 if operation == "and" else 0]) * unit
            yield dict(width=width, operation=operation, payloads=[lhs, rhs],
                       lengths=[page + unit, page + unit], nbits=page * 8 + width,
                       offset=page * 8, result=page * 8 + bit)


def padding_cases():
    for width, operation in product(WIDTHS, OPERATIONS):
        for nbits in range(1, 2 * width):
            readable = (nbits + 7) // 8
            needed = extent(width, nbits)
            if readable == needed:
                continue
            for matched in (False, True):
                lhs = singleton(readable, nbits - 1) if matched else bytes(readable)
                rhs = bytes([255 if operation == "and" else 0]) * readable
                result = model(width, operation, lhs.ljust(needed, b"\xff"), rhs.ljust(needed, b"\0"), nbits, 0)
                yield dict(width=width, operation=operation, payloads=[lhs, rhs], lengths=[needed, needed],
                           nbits=nbits, offset=0, result=result)


def literals():
    rows = [
        ((32, "and", b"\x12\0\0\0", b"\x10\0\0\0", 8, 0, "literal-and"), 4),
        ((32, "andnot", b"\x12\0\0\0", b"\x10\0\0\0", 8, 0, "literal-andnot"), 1),
        ((64, "and", b"\x81" + bytes(7), b"\xff" * 8, 7, 1, "literal-tail"), 7),
        ((64, "andnot", b"\xff" * 8, b"\xff" * 8, 64, 0, "literal-absent"), 64),
        ((32, "and", bytes([255]) * 4, bytes([255]) * 4, 32, 1 << 32, "literal-offset"), 32),
        ((64, "and", b"\x01", b"\xff", 1, 0, "literal-word-extent"), INVALID),
        ((32, "andnot", b"", b"", 1, MASK, "literal-extent-before-done"), INVALID),
        ((64, "and", b"", b"", 0, MASK, "literal-empty"), 0),
    ]
    for case, expected in rows:
        if model(*case) != expected:
            raise ValueError("Independent literal differs: " + case[-1])
    for width in WIDTHS:
        required = extent(width, MASK)
        if required != 1 << 61 or shape(width, required, required, MASK, MASK) != MASK:
            raise ValueError("Full-u64 rounded word capacity differs")
        if shape(width, required - 1, required, MASK, MASK) != INVALID:
            raise ValueError("Full-u64 incomplete capacity accepted")
    return len(rows) + 2 * len(WIDTHS)


def controls():
    def case(width, operation, lhs, rhs, nbits, offset):
        return width, operation, lhs, rhs, nbits, offset, "compiled-control"
    return [
        dict(name="and-became-or32", width=32, operation="and",
             old="ob_combined:u64 = bit.and(ob_left,ob_right)",
             new="ob_combined:u64 = bit.or(ob_left,ob_right)",
             case=case(32, "and", b"\x01" + bytes(3), b"\x02" + bytes(3), 8, 0), actual=0),
        dict(name="andnot-missing-complement64", width=64, operation="andnot",
             old="ob_combined:u64 = bit.and(ob_left,ob_inverted)",
             new="ob_combined:u64 = bit.and(ob_left,ob_right)",
             case=case(64, "andnot", b"\x01" + bytes(7), b"\x01" + bytes(7), 8, 0), actual=0),
        dict(name="andnot-swapped-operands32", width=32, operation="andnot",
             old="ob_inverted:u64 = bit.xor(ob_right,ob_all)\n  ob_combined:u64 = bit.and(ob_left,ob_inverted)",
             new="ob_inverted:u64 = bit.xor(ob_left,ob_all)\n  ob_combined:u64 = bit.and(ob_right,ob_inverted)",
             case=case(32, "andnot", b"\x01" + bytes(3), bytes(4), 8, 0), actual=8),
        dict(name="missing-head-mask64", width=64, operation="and",
             old="ob_candidate:u64 = bit.and(ob_combined,ob_mask)",
             new="ob_candidate:u64 = bit.and(ob_combined,ob_combined)",
             case=case(64, "and", b"\x21" + bytes(7), bytes([255]) * 8, 8, 4), actual=0),
        dict(name="missing-tail-clamp32", width=32, operation="and",
             old="rs_result:u64 = select(rs_inside,rs_position,rs_nbits)",
             new="rs_result:u64 = select(rs_inside,rs_position,rs_position)",
             case=case(32, "and", b"\x80" + bytes(3), bytes([255]) * 4, 5, 0), actual=7),
        dict(name="partial-word-admitted64", width=64, operation="andnot",
             old="cp_required:u64 = int.shl.checked(cp_words,cp_byte_log)",
             new="cp_required:u64 = int.shr.checked(cp_words,cp_zero)",
             case=case(64, "andnot", b"\x01", b"\0", 1, 0), actual=0),
        dict(name="count-narrowed-to32", width=64, operation="and",
             old="  branch st_valid capacity(lhs,rhs,nbits,offset) invalid()",
             new='  st_low:u32 = int.cast(nbits) {"mode":"wrap"}\n  st_narrow:u64 = int.cast(st_low) {"mode":"wrap"}\n  branch st_valid capacity(lhs,rhs,st_narrow,offset) invalid()',
             case=case(64, "and", b"\x01" + bytes(7), bytes([255]) * 8, (1 << 32) + 1, 0), actual=0),
        dict(name="offset-narrowed-to32", width=32, operation="andnot",
             old="  branch st_valid capacity(lhs,rhs,nbits,offset) invalid()",
             new='  st_low:u32 = int.cast(offset) {"mode":"wrap"}\n  st_narrow:u64 = int.cast(st_low) {"mode":"wrap"}\n  branch st_valid capacity(lhs,rhs,nbits,st_narrow) invalid()',
             case=case(32, "andnot", b"\x01" + bytes(3), bytes(4), 8, 1 << 32), actual=0),
    ]


if __name__ == "__main__":
    from collections import Counter
    import json
    counts = Counter((width, operation) for width, operation, *rest in cases())
    print(json.dumps(dict(literals=literals(), cases=sum(counts.values()),
                          by_export={f"{width}-{operation}": count for (width, operation), count in counts.items()}), sort_keys=True))
