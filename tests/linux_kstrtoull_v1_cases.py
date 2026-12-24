#!/usr/bin/env python3
"""Raw inputs and literal witnesses; no producer imports or generated answers."""
from dataclasses import dataclass

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
EXPORT = "native_linux_kstrtoull_v1"
POISON = bytes.fromhex("a6d35c91e807b24f")
EINVAL = (-22) & MASK
ERANGE = (-34) & MASK


@dataclass(frozen=True)
class Case:
    name: str
    captured: bytes
    raw_base: int
    output: bytes = POISON

    @property
    def entry(self):
        return EXPORT


# These are fixed literal facts, not values obtained from the HIA or oracle.
# Tuple fields: identifier, full captured bytes, raw base, status, value/None.
LITERALS = (
    ("decimal-zero", b"0\0", 10, 0, 0),
    ("decimal-max", b"18446744073709551615\0", 10, 0, 18446744073709551615),
    ("decimal-overflow", b"18446744073709551616\0", 10, ERANGE, None),
    ("overflow-before-junk", b"18446744073709551616!\0", 10, ERANGE, None),
    ("max-before-junk", b"18446744073709551615!\0", 10, EINVAL, None),
    ("zero-radix-hex", b"0XfF\0", 0, 0, 255),
    ("explicit-hex-no-prefix", b"fF\0", 16, 0, 255),
    ("explicit-hex-prefix", b"0x10\0", 16, 0, 16),
    ("hex-max", b"FFFFFFFFFFFFFFFF\0", 16, 0, 18446744073709551615),
    ("hex-overflow", b"10000000000000000\0", 16, ERANGE, None),
    ("auto-octal", b"077\0", 0, 0, 63),
    ("explicit-decimal-leading-zero", b"077\0", 10, 0, 77),
    ("octal-invalid-eight", b"08\0", 0, EINVAL, None),
    ("incomplete-auto-hex", b"0x\0", 0, EINVAL, None),
    ("invalid-auto-hex", b"0xg\0", 0, EINVAL, None),
    ("incomplete-explicit-hex", b"0x\0", 16, EINVAL, None),
    ("no-binary-prefix", b"0b1\0", 0, EINVAL, None),
    ("binary-max", b"1111111111111111111111111111111111111111111111111111111111111111\0", 2, 0, 18446744073709551615),
    ("base-one-zeros", b"000\0", 1, 0, 0),
    ("base-one-plus-newline", b"+000\n\0", 1, 0, 0),
    ("base-one-nonzero", b"01\0", 1, EINVAL, None),
    ("leading-plus", b"+42\0", 10, 0, 42),
    ("double-plus", b"++42\0", 10, EINVAL, None),
    ("minus-zero", b"-0\0", 10, EINVAL, None),
    ("leading-space", b" 1\0", 10, EINVAL, None),
    ("leading-tab", b"\t1\0", 10, EINVAL, None),
    ("single-newline", b"42\n\0", 10, 0, 42),
    ("double-newline", b"42\n\n\0", 10, EINVAL, None),
    ("newline-first", b"\n42\0", 10, EINVAL, None),
    ("crlf-refusal", b"42\r\n\0", 10, EINVAL, None),
    ("embedded-nul", b"42\0ignored\n\xff", 10, 0, 42),
    ("empty-string", b"\0ignored", 10, EINVAL, None),
    ("missing-nul", b"42", 10, EINVAL, None),
    ("nonascii-digit", b"\xb2\0", 10, EINVAL, None),
    ("base-high32-alias", b"42\0", 9223372036854775818, 0, 42),
    ("unsupported-normalized-base", b"42\0", 17, EINVAL, None),
)


def encode(value, base):
    if base < 2 or not 0 <= value:
        raise ValueError("test input encoder range")
    alphabet = b"0123456789abcdef"
    if not value:
        return b"0"
    digits = []
    while value:
        value, residue = divmod(value, base)
        digits.append(alphabet[residue])
    return bytes(reversed(digits))


def cases():
    for name, raw, base, _, _ in LITERALS:
        yield Case("literal-" + name, raw, base)
    aliases = (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000)
    for base in range(2, 17):
        values = (0, 1, base - 1, base, base + 1, (1 << 32) - 1,
                  1 << 32, (1 << 60) - 1, 1 << 60, (1 << 63) - 1,
                  1 << 63, MASK - 1, MASK, MASK + 1, MASK * base + base - 1)
        for index, value in enumerate(values):
            raw = encode(value, base)
            for variant, token in enumerate((raw, b"+" + raw, raw + b"\n",
                                              raw + b"!", raw + b"\n!")):
                for alias_index, high in enumerate(aliases):
                    yield Case(f"radix-{base}-{index}-{variant}-{alias_index}",
                               token + b"\0", high | base)
    tokens = (b"", b"+", b"-", b"++", b"0x", b"0X", b"0xg", b"0x0",
              b"+0Xff", b"00x1", b"0b1", b"077", b"08", b"0x_",
              b"0x 1", b"0x\n", b" 0", b"-1", b"00", b"000\n",
              b"1\n", b"1\n\n", b"1\r", b"1\r\n")
    for base in (0, 1, 2, 8, 10, 16):
        for index, token in enumerate(tokens):
            yield Case(f"lexical-{base}-{index}", token + b"\0", base)
    for octet in range(256):
        for base in (0, 10, 16):
            yield Case(f"all-octets-head-{base}-{octet}", bytes([octet, 0]), base)
            yield Case(f"all-octets-tail-{base}-{octet}", b"1" + bytes([octet, 0]), base)
    for base in (0, 1, 8, 10, 16, 17, U32):
        for index, raw in enumerate((b"", b"\0", b"0", b"1\0", b"0" * 4095 + b"\0",
                                     b"9" * 4095 + b"\0", b"0" * 4096,
                                     b"0" * 4096 + b"\0", b"1\0" + b"\xff" * 4094)):
            yield Case(f"capture-boundary-{base}-{index}", raw, base)
    for size in (0, 1, 7, 9, 15, 16, 4096):
        for index, raw in enumerate((b"1\0", b"18446744073709551616!\0", b"", b"0" * 4097)):
            yield Case(f"output-shape-{size}-{index}", raw, 10,
                       bytes((37 * i + 19) & 255 for i in range(size)))
    for base in (1, 8, 10, 16):
        for length in (0, 1, 2, 15, 16, 17, 63, 64, 65, 255, 4094):
            yield Case(f"zero-prefix-{base}-{length}", b"0" * length + b"1\0", base)


def selected_cases():
    return tuple(cases())
