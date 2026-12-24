#!/usr/bin/env python3
"""Raw inputs and literal witnesses; no producer imports or generated answers."""
from dataclasses import dataclass

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
EXPORT = "native_linux_kstrtoll_v1"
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
# Tuple fields: identifier, full captured bytes, raw base, status, signed value/None.
LITERALS = (
    ("zero", b"0\0", 10, 0, 0),
    ("minus-zero", b"-0\0", 10, 0, 0),
    ("plus-zero", b"+0\0", 10, 0, 0),
    ("signed-max", b"9223372036854775807\0", 10, 0, 9223372036854775807),
    ("plus-signed-max", b"+9223372036854775807\0", 10, 0, 9223372036854775807),
    ("signed-min", b"-9223372036854775808\0", 10, 0, -9223372036854775808),
    ("positive-sign-bit", b"9223372036854775808\0", 10, ERANGE, None),
    ("below-signed-min", b"-9223372036854775809\0", 10, ERANGE, None),
    ("positive-u64-max", b"18446744073709551615\0", 10, ERANGE, None),
    ("negative-u64-max", b"-18446744073709551615\0", 10, ERANGE, None),
    ("unsigned-overflow", b"18446744073709551616\0", 10, ERANGE, None),
    ("negative-unsigned-overflow", b"-18446744073709551616\0", 10, ERANGE, None),
    ("signed-range-after-tail", b"9223372036854775808!\0", 10, EINVAL, None),
    ("negative-range-after-tail", b"-9223372036854775809!\0", 10, EINVAL, None),
    ("negative-min-before-junk", b"-9223372036854775808!\0", 10, EINVAL, None),
    ("u64-max-before-junk", b"18446744073709551615!\0", 10, EINVAL, None),
    ("negative-u64-max-before-junk", b"-18446744073709551615!\0", 10, EINVAL, None),
    ("unsigned-overflow-before-tail", b"18446744073709551616!\0", 10, ERANGE, None),
    ("negative-unsigned-overflow-before-tail", b"-18446744073709551616!\0", 10, ERANGE, None),
    ("signed-min-single-newline", b"-9223372036854775808\n\0", 10, 0, -9223372036854775808),
    ("signed-max-single-newline", b"9223372036854775807\n\0", 10, 0, 9223372036854775807),
    ("negative-one", b"-1\0", 10, 0, -1),
    ("leading-plus", b"+42\0", 10, 0, 42),
    ("minus-plus", b"-+1\0", 10, EINVAL, None),
    ("plus-minus", b"+-1\0", 10, EINVAL, None),
    ("double-minus", b"--1\0", 10, EINVAL, None),
    ("double-plus", b"++1\0", 10, EINVAL, None),
    ("minus-alone", b"-\0", 10, EINVAL, None),
    ("plus-alone", b"+\0", 10, EINVAL, None),
    ("auto-hex-negative", b"-0XfF\0", 0, 0, -255),
    ("auto-hex-plus", b"+0XfF\0", 0, 0, 255),
    ("explicit-hex-negative", b"-fF\0", 16, 0, -255),
    ("hex-signed-max", b"7fffffffffffffff\0", 16, 0, 9223372036854775807),
    ("hex-signed-min", b"-8000000000000000\0", 16, 0, -9223372036854775808),
    ("auto-hex-signed-min", b"-0x8000000000000000\0", 0, 0, -9223372036854775808),
    ("hex-positive-sign-bit", b"8000000000000000\0", 16, ERANGE, None),
    ("hex-below-min", b"-8000000000000001\0", 16, ERANGE, None),
    ("hex-unsigned-overflow", b"-10000000000000000!\0", 16, ERANGE, None),
    ("binary-min", b"-1000000000000000000000000000000000000000000000000000000000000000\0", 2, 0, -9223372036854775808),
    ("binary-max", b"111111111111111111111111111111111111111111111111111111111111111\0", 2, 0, 9223372036854775807),
    ("octal-negative", b"-077\0", 0, 0, -63),
    ("explicit-decimal-negative", b"-077\0", 10, 0, -77),
    ("octal-invalid-eight", b"-08\0", 0, EINVAL, None),
    ("incomplete-auto-hex", b"-0x\0", 0, EINVAL, None),
    ("invalid-auto-hex", b"-0xg\0", 0, EINVAL, None),
    ("incomplete-explicit-hex", b"-0x\0", 16, EINVAL, None),
    ("no-binary-prefix", b"-0b1\0", 0, EINVAL, None),
    ("base-one-zero", b"000\0", 1, 0, 0),
    ("base-one-negative-zero", b"-000\n\0", 1, 0, 0),
    ("base-one-plus-zero", b"+000\n\0", 1, 0, 0),
    ("base-one-nonzero", b"-01\0", 1, EINVAL, None),
    ("leading-space", b" -1\0", 10, EINVAL, None),
    ("sign-before-space", b"- 1\0", 10, EINVAL, None),
    ("leading-tab", b"\t1\0", 10, EINVAL, None),
    ("newline-first", b"\n1\0", 10, EINVAL, None),
    ("double-newline", b"-1\n\n\0", 10, EINVAL, None),
    ("crlf-refusal", b"-1\r\n\0", 10, EINVAL, None),
    ("first-nul-suffix-ignored", b"-42\0+garbage\n\xff", 10, 0, -42),
    ("empty-string", b"\0-42", 10, EINVAL, None),
    ("missing-nul", b"-42", 10, EINVAL, None),
    ("nonascii-digit", b"-\xb2\0", 10, EINVAL, None),
    ("base-high32-alias", b"-42\0", 9223372036854775818, 0, -42),
    ("normalized-base-refusal", b"-42\0", 17, EINVAL, None),
    ("zero-base-high32", b"-077\0", 4294967296, 0, -63),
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
                  1 << 32, (1 << 60) - 1, 1 << 60, (1 << 63) - 2,
                  (1 << 63) - 1, 1 << 63, (1 << 63) + 1,
                  MASK - 1, MASK, MASK + 1, MASK * base + base - 1)
        for index, value in enumerate(values):
            raw = encode(value, base)
            variants = (raw, b"+" + raw, b"-" + raw, raw + b"\n",
                        b"-" + raw + b"\n", raw + b"!", b"-" + raw + b"!",
                        raw + b"\n!", b"-" + raw + b"\n!")
            for variant, token in enumerate(variants):
                for alias_index, high in enumerate(aliases):
                    yield Case(f"radix-{base}-{index}-{variant}-{alias_index}",
                               token + b"\0", high | base)
    tokens = (b"", b"+", b"-", b"++", b"--", b"-+", b"+-", b"-+0", b"+-0",
              b"0x", b"0X", b"-0x", b"+0x", b"-0xg", b"-0x0", b"-0Xff",
              b"+0Xff", b"00x1", b"-00x1", b"-0b1", b"-077", b"-08",
              b"0x_", b"-0x 1", b"-0x\n", b" 0", b"- 0", b"-1", b"-00",
              b"-000\n", b"1\n", b"-1\n\n", b"1\r", b"-1\r\n")
    for base in (0, 1, 2, 8, 10, 16):
        for index, token in enumerate(tokens):
            yield Case(f"lexical-{base}-{index}", token + b"\0", base)
    for octet in range(256):
        for base in (0, 10, 16):
            for kind, token in enumerate((bytes([octet]), b"-" + bytes([octet]),
                                           b"1" + bytes([octet]), b"-1" + bytes([octet]))):
                yield Case(f"all-octets-{kind}-{base}-{octet}", token + b"\0", base)
    for base in (0, 1, 8, 10, 16, 17, U32):
        for index, raw in enumerate((b"", b"\0", b"-0", b"-1\0",
                                     b"0" * 4095 + b"\0", b"-" + b"0" * 4094 + b"\0",
                                     b"-" + b"9" * 4094 + b"\0", b"0" * 4096,
                                     b"-" + b"0" * 4095 + b"\0", b"-1\0" + b"\xff" * 4093)):
            yield Case(f"capture-boundary-{base}-{index}", raw, base)
    for size in (0, 1, 7, 9, 15, 16, 4096):
        for index, raw in enumerate((b"-1\0", b"-9223372036854775808\0",
                                     b"9223372036854775808!\0", b"-18446744073709551616!\0",
                                     b"", b"0" * 4097)):
            yield Case(f"output-shape-{size}-{index}", raw, 10,
                       bytes((37 * i + 19) & 255 for i in range(size)))
    for base in (1, 8, 10, 16):
        for length in (0, 1, 2, 15, 16, 17, 63, 64, 65, 255, 4094):
            for sign in (b"", b"+", b"-"):
                yield Case(f"zero-prefix-{base}-{length}-{sign.hex()}",
                           sign + b"0" * length + b"1\0", base)

def selected_cases():
    return tuple(cases())
