#!/usr/bin/env python3
"""Raw two-entry 32-bit inputs and fixed facts; no producer imports."""
from dataclasses import dataclass

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
UNSIGNED_EXPORT = "native_linux_kstrtouint_v1"
SIGNED_EXPORT = "native_linux_kstrtoint_v1"
EXPORTS = (UNSIGNED_EXPORT, SIGNED_EXPORT)
POISON = bytes.fromhex("a6d35c91")
EINVAL = (-22) & MASK
ERANGE = (-34) & MASK


@dataclass(frozen=True)
class Case:
    name: str
    entry: str
    captured: bytes
    raw_base: int
    output: bytes = POISON


# Fixed independently specified facts; no HIA or oracle produces these values.
# Fields: identifier, exact public entry, complete captured bytes, raw base,
# raw status, mathematical unsigned32/signed32 value or None.
LITERALS = (
    ("u-zero", UNSIGNED_EXPORT, b"0\0", 10, 0, 0),
    ("u-plus-zero", UNSIGNED_EXPORT, b"+0\0", 10, 0, 0),
    ("u-plus-forty-two", UNSIGNED_EXPORT, b"+42\0", 10, 0, 42),
    ("u-single-newline", UNSIGNED_EXPORT, b"42\n\0", 10, 0, 42),
    ("u-empty-string", UNSIGNED_EXPORT, b"\0more", 10, EINVAL, None),
    ("u-missing-nul", UNSIGNED_EXPORT, b"42", 10, EINVAL, None),
    ("u-plus-alone", UNSIGNED_EXPORT, b"+\0", 10, EINVAL, None),
    ("u-double-plus", UNSIGNED_EXPORT, b"++1\0", 10, EINVAL, None),
    ("u-plus-minus", UNSIGNED_EXPORT, b"+-1\0", 10, EINVAL, None),
    ("u-leading-space", UNSIGNED_EXPORT, b" 1\0", 10, EINVAL, None),
    ("u-leading-tab", UNSIGNED_EXPORT, b"\t1\0", 10, EINVAL, None),
    ("u-double-newline", UNSIGNED_EXPORT, b"1\n\n\0", 10, EINVAL, None),
    ("u-crlf", UNSIGNED_EXPORT, b"1\r\n\0", 10, EINVAL, None),
    ("u-first-nul-ignores-suffix", UNSIGNED_EXPORT, b"42\0garbage\n\xff", 10, 0, 42),
    ("u-nonascii-digit", UNSIGNED_EXPORT, b"\xb2\0", 10, EINVAL, None),
    ("u-base-one-zero", UNSIGNED_EXPORT, b"000\0", 1, 0, 0),
    ("u-base-one-plus-zero", UNSIGNED_EXPORT, b"+000\n\0", 1, 0, 0),
    ("u-base-one-nonzero", UNSIGNED_EXPORT, b"01\0", 1, EINVAL, None),
    ("u-auto-hex", UNSIGNED_EXPORT, b"0XfF\0", 0, 0, 255),
    ("u-auto-octal", UNSIGNED_EXPORT, b"077\0", 0, 0, 63),
    ("u-auto-octal-eight", UNSIGNED_EXPORT, b"08\0", 0, EINVAL, None),
    ("u-incomplete-auto-hex", UNSIGNED_EXPORT, b"0x\0", 0, EINVAL, None),
    ("u-invalid-auto-hex", UNSIGNED_EXPORT, b"0xg\0", 0, EINVAL, None),
    ("u-no-binary-prefix", UNSIGNED_EXPORT, b"0b1\0", 0, EINVAL, None),
    ("u-raw-high32-base", UNSIGNED_EXPORT, b"42\0", 9223372036854775818, 0, 42),
    ("u-raw-high32-auto", UNSIGNED_EXPORT, b"077\0", 4294967296, 0, 63),
    ("u-base-above-sixteen", UNSIGNED_EXPORT, b"42\0", 17, EINVAL, None),
    ("u-u64-max-junk", UNSIGNED_EXPORT, b"18446744073709551615!\0", 10, EINVAL, None),
    ("u-u64-overflow-junk", UNSIGNED_EXPORT, b"18446744073709551616!\0", 10, ERANGE, None),
    ("u-u64-overflow-newline", UNSIGNED_EXPORT, b"18446744073709551616\n\0", 10, ERANGE, None),
    ("s-zero", SIGNED_EXPORT, b"0\0", 10, 0, 0),
    ("s-plus-zero", SIGNED_EXPORT, b"+0\0", 10, 0, 0),
    ("s-plus-forty-two", SIGNED_EXPORT, b"+42\0", 10, 0, 42),
    ("s-single-newline", SIGNED_EXPORT, b"42\n\0", 10, 0, 42),
    ("s-empty-string", SIGNED_EXPORT, b"\0more", 10, EINVAL, None),
    ("s-missing-nul", SIGNED_EXPORT, b"42", 10, EINVAL, None),
    ("s-plus-alone", SIGNED_EXPORT, b"+\0", 10, EINVAL, None),
    ("s-double-plus", SIGNED_EXPORT, b"++1\0", 10, EINVAL, None),
    ("s-plus-minus", SIGNED_EXPORT, b"+-1\0", 10, EINVAL, None),
    ("s-leading-space", SIGNED_EXPORT, b" 1\0", 10, EINVAL, None),
    ("s-leading-tab", SIGNED_EXPORT, b"\t1\0", 10, EINVAL, None),
    ("s-double-newline", SIGNED_EXPORT, b"1\n\n\0", 10, EINVAL, None),
    ("s-crlf", SIGNED_EXPORT, b"1\r\n\0", 10, EINVAL, None),
    ("s-first-nul-ignores-suffix", SIGNED_EXPORT, b"42\0garbage\n\xff", 10, 0, 42),
    ("s-nonascii-digit", SIGNED_EXPORT, b"\xb2\0", 10, EINVAL, None),
    ("s-base-one-zero", SIGNED_EXPORT, b"000\0", 1, 0, 0),
    ("s-base-one-plus-zero", SIGNED_EXPORT, b"+000\n\0", 1, 0, 0),
    ("s-base-one-nonzero", SIGNED_EXPORT, b"01\0", 1, EINVAL, None),
    ("s-auto-hex", SIGNED_EXPORT, b"0XfF\0", 0, 0, 255),
    ("s-auto-octal", SIGNED_EXPORT, b"077\0", 0, 0, 63),
    ("s-auto-octal-eight", SIGNED_EXPORT, b"08\0", 0, EINVAL, None),
    ("s-incomplete-auto-hex", SIGNED_EXPORT, b"0x\0", 0, EINVAL, None),
    ("s-invalid-auto-hex", SIGNED_EXPORT, b"0xg\0", 0, EINVAL, None),
    ("s-no-binary-prefix", SIGNED_EXPORT, b"0b1\0", 0, EINVAL, None),
    ("s-raw-high32-base", SIGNED_EXPORT, b"42\0", 9223372036854775818, 0, 42),
    ("s-raw-high32-auto", SIGNED_EXPORT, b"077\0", 4294967296, 0, 63),
    ("s-base-above-sixteen", SIGNED_EXPORT, b"42\0", 17, EINVAL, None),
    ("s-u64-max-junk", SIGNED_EXPORT, b"18446744073709551615!\0", 10, EINVAL, None),
    ("s-u64-overflow-junk", SIGNED_EXPORT, b"18446744073709551616!\0", 10, ERANGE, None),
    ("s-u64-overflow-newline", SIGNED_EXPORT, b"18446744073709551616\n\0", 10, ERANGE, None),
    ("u-uint32-max", UNSIGNED_EXPORT, b"4294967295\0", 10, 0, 4294967295),
    ("u-plus-uint32-max", UNSIGNED_EXPORT, b"+4294967295\0", 10, 0, 4294967295),
    ("u-uint32-max-newline", UNSIGNED_EXPORT, b"4294967295\n\0", 10, 0, 4294967295),
    ("u-uint32-previous", UNSIGNED_EXPORT, b"4294967294\0", 10, 0, 4294967294),
    ("u-uint32-overflow", UNSIGNED_EXPORT, b"4294967296\0", 10, ERANGE, None),
    ("u-uint32-overflow-tail", UNSIGNED_EXPORT, b"4294967296!\0", 10, EINVAL, None),
    ("u-u64-max", UNSIGNED_EXPORT, b"18446744073709551615\0", 10, ERANGE, None),
    ("u-negative-one", UNSIGNED_EXPORT, b"-1\0", 10, EINVAL, None),
    ("u-negative-zero", UNSIGNED_EXPORT, b"-0\0", 10, EINVAL, None),
    ("u-negative-overflow-is-grammar", UNSIGNED_EXPORT, b"-18446744073709551616!\0", 10, EINVAL, None),
    ("u-minus-plus", UNSIGNED_EXPORT, b"-+1\0", 10, EINVAL, None),
    ("u-base-one-negative-zero", UNSIGNED_EXPORT, b"-000\n\0", 1, EINVAL, None),
    ("u-hex-uint32-max", UNSIGNED_EXPORT, b"ffffffff\0", 16, 0, 4294967295),
    ("u-auto-hex-uint32-max", UNSIGNED_EXPORT, b"0XFFFFFFFF\0", 0, 0, 4294967295),
    ("u-hex-uint32-overflow", UNSIGNED_EXPORT, b"100000000\0", 16, ERANGE, None),
    ("u-hex-overflow-tail", UNSIGNED_EXPORT, b"100000000!\0", 16, EINVAL, None),
    ("u-binary-uint32-max", UNSIGNED_EXPORT, b"11111111111111111111111111111111\0", 2, 0, 4294967295),
    ("u-octal-uint32-max", UNSIGNED_EXPORT, b"37777777777\0", 8, 0, 4294967295),
    ("u-signed-bit-is-unsigned", UNSIGNED_EXPORT, b"2147483648\0", 10, 0, 2147483648),
    ("u-byte-order", UNSIGNED_EXPORT, b"01020304\0", 16, 0, 16909060),
    ("s-negative-zero", SIGNED_EXPORT, b"-0\0", 10, 0, 0),
    ("s-negative-one", SIGNED_EXPORT, b"-1\0", 10, 0, -1),
    ("s-int32-max", SIGNED_EXPORT, b"2147483647\0", 10, 0, 2147483647),
    ("s-int32-min", SIGNED_EXPORT, b"-2147483648\0", 10, 0, -2147483648),
    ("s-int32-max-newline", SIGNED_EXPORT, b"2147483647\n\0", 10, 0, 2147483647),
    ("s-int32-min-newline", SIGNED_EXPORT, b"-2147483648\n\0", 10, 0, -2147483648),
    ("s-above-int32-max", SIGNED_EXPORT, b"2147483648\0", 10, ERANGE, None),
    ("s-below-int32-min", SIGNED_EXPORT, b"-2147483649\0", 10, ERANGE, None),
    ("s-above-int32-tail", SIGNED_EXPORT, b"2147483648!\0", 10, EINVAL, None),
    ("s-below-int32-tail", SIGNED_EXPORT, b"-2147483649!\0", 10, EINVAL, None),
    ("s-int64-max", SIGNED_EXPORT, b"9223372036854775807\0", 10, ERANGE, None),
    ("s-int64-min", SIGNED_EXPORT, b"-9223372036854775808\0", 10, ERANGE, None),
    ("s-int64-overflow-tail", SIGNED_EXPORT, b"9223372036854775808!\0", 10, EINVAL, None),
    ("s-negative-int64-overflow-tail", SIGNED_EXPORT, b"-9223372036854775809!\0", 10, EINVAL, None),
    ("s-negative-u64-max-tail", SIGNED_EXPORT, b"-18446744073709551615!\0", 10, EINVAL, None),
    ("s-negative-u64-overflow-tail", SIGNED_EXPORT, b"-18446744073709551616!\0", 10, ERANGE, None),
    ("s-minus-plus", SIGNED_EXPORT, b"-+1\0", 10, EINVAL, None),
    ("s-double-minus", SIGNED_EXPORT, b"--1\0", 10, EINVAL, None),
    ("s-minus-alone", SIGNED_EXPORT, b"-\0", 10, EINVAL, None),
    ("s-base-one-negative-zero", SIGNED_EXPORT, b"-000\n\0", 1, 0, 0),
    ("s-negative-auto-hex", SIGNED_EXPORT, b"-0XfF\0", 0, 0, -255),
    ("s-hex-int32-max", SIGNED_EXPORT, b"7fffffff\0", 16, 0, 2147483647),
    ("s-hex-int32-min", SIGNED_EXPORT, b"-80000000\0", 16, 0, -2147483648),
    ("s-hex-positive-sign-bit", SIGNED_EXPORT, b"80000000\0", 16, ERANGE, None),
    ("s-hex-below-int32-min", SIGNED_EXPORT, b"-80000001\0", 16, ERANGE, None),
    ("s-binary-int32-min", SIGNED_EXPORT, b"-10000000000000000000000000000000\0", 2, 0, -2147483648),
    ("s-binary-int32-max", SIGNED_EXPORT, b"1111111111111111111111111111111\0", 2, 0, 2147483647),
    ("s-negative-octal", SIGNED_EXPORT, b"-077\0", 0, 0, -63),
    ("s-negative-first-nul", SIGNED_EXPORT, b"-42\0+garbage\xff", 10, 0, -42),
    ("s-negative-byte-order", SIGNED_EXPORT, b"-01020304\0", 16, 0, -16909060),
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
    for name, entry, raw, base, _, _ in LITERALS:
        yield Case("literal-" + name, entry, raw, base)
    aliases = (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000)
    for entry in EXPORTS:
        label = "u32" if entry == UNSIGNED_EXPORT else "s32"
        for base in range(2, 17):
            values = (0, 1, base - 1, base, base + 1,
                      (1 << 31) - 2, (1 << 31) - 1, 1 << 31, (1 << 31) + 1,
                      U32, U32 + 1, (1 << 63) - 1, 1 << 63,
                      MASK, MASK + 1, MASK * base + base - 1)
            for index, value in enumerate(values):
                raw = encode(value, base)
                variants = (raw, b"+" + raw, b"-" + raw,
                            raw + b"\n", raw + b"!", raw + b"\n!")
                for variant, token in enumerate(variants):
                    for alias_index, high in enumerate(aliases):
                        yield Case(f"{label}-radix-{base}-{index}-{variant}-{alias_index}",
                                   entry, token + b"\0", high | base)
        tokens = (b"", b"+", b"-", b"++", b"--", b"-+", b"+-", b"-+0", b"+-0",
                  b"0x", b"0X", b"-0x", b"+0x", b"-0xg", b"-0x0", b"-0Xff",
                  b"+0Xff", b"00x1", b"-00x1", b"-0b1", b"-077", b"-08",
                  b"0x_", b"-0x 1", b"-0x\n", b" 0", b"- 0", b"-1", b"-00",
                  b"-000\n", b"1\n", b"-1\n\n", b"1\r", b"-1\r\n")
        for base in (0, 1, 2, 8, 10, 16):
            for index, token in enumerate(tokens):
                yield Case(f"{label}-lexical-{base}-{index}", entry, token + b"\0", base)
        for octet in range(256):
            for base in (0, 10, 16):
                for kind, token in enumerate((bytes([octet]), b"-" + bytes([octet]),
                                               b"1" + bytes([octet]), b"-1" + bytes([octet]))):
                    yield Case(f"{label}-all-octets-{kind}-{base}-{octet}",
                               entry, token + b"\0", base)
        for base in (0, 1, 8, 10, 16, 17, U32):
            for index, raw in enumerate((b"", b"\0", b"-0", b"-1\0",
                                         b"0" * 4095 + b"\0", b"-" + b"0" * 4094 + b"\0",
                                         b"-" + b"9" * 4094 + b"\0", b"0" * 4096,
                                         b"-" + b"0" * 4095 + b"\0", b"-1\0" + b"\xff" * 4093)):
                yield Case(f"{label}-capture-boundary-{base}-{index}", entry, raw, base)
        for size in (0, 1, 3, 5, 7, 8, 4096):
            for index, raw in enumerate((b"-1\0", b"-2147483648\0",
                                         b"4294967296!\0", b"-18446744073709551616!\0",
                                         b"", b"0" * 4097)):
                yield Case(f"{label}-output-shape-{size}-{index}", entry, raw, 10,
                           bytes((37 * i + 19) & 255 for i in range(size)))
        for base in (1, 8, 10, 16):
            for length in (0, 1, 2, 15, 16, 17, 63, 64, 65, 255, 4094):
                for sign in (b"", b"+", b"-"):
                    yield Case(f"{label}-zero-prefix-{base}-{length}-{sign.hex()}",
                               entry, sign + b"0" * length + b"1\0", base)

def selected_cases():
    return tuple(cases())
