#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Deterministic finite captured-view corpus; no oracle or HIA imports."""
MASK64 = (1 << 64) - 1
ENTRIES = (
    ("native_linux_find_next_bit32_v1", 32, False),
    ("native_linux_find_next_zero_bit32_v1", 32, True),
    ("native_linux_find_next_bit64_v1", 64, False),
    ("native_linux_find_next_zero_bit64_v1", 64, True),
)
SHORT_SIZES = (0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65,
               95, 96, 97, 127, 128, 129, 255, 256, 257)
OUTPUT = bytes.fromhex("a55ac33c96696996")


def row(label, entry, captured, size, offset, output=OUTPUT):
    return {"label": label, "entry": entry,
            "arguments": (bytes(captured), size, offset, bytearray(output))}


def selected_cases():
    for entry, width, find_zero in ENTRIES:
        unit = width // 8
        fill = 255 if find_zero else 0
        prefix = entry + "/"
        for byte in range(256):
            captured = bytes([byte]) + bytes([fill]) * (unit - 1)
            for offset in (0, 1, 7, 8, 9):
                yield row(prefix + "byte/%d/%d" % (byte, offset),
                          entry, captured, 8, offset)
        for size in SHORT_SIZES:
            length = ((size + width - 1) // width) * unit
            offsets = sorted({0, 1, width - 1, width, width + 1,
                              max(0, size - 1), size, size + 1})
            for pattern in (0, 255, 85, 170):
                captured = bytes([pattern]) * length
                for offset in offsets:
                    yield row(prefix + "boundary/%d/%d/%d" % (size, pattern, offset),
                              entry, captured, size, offset)
        for position in range(2 * width + 3):
            captured = bytearray([fill] * (3 * unit))
            captured[position // 8] ^= 1 << (position % 8)
            for kind, size, offset in (
                    ("before", 2 * width + 3, 0),
                    ("at", 2 * width + 3, position),
                    ("after", 2 * width + 3, position + 1),
                    ("outside-tail", position, 0),
                    ("inside-tail", position + 1, 0)):
                yield row(prefix + "single/%d/%s" % (position, kind),
                          entry, captured, size, offset)
        state = 0x9E3779B97F4A7C15 ^ width ^ int(find_zero)
        for index in range(512):
            state = (state * 6364136223846793005 + 1442695040888963407) & MASK64
            length = state % 129
            stream, captured = state, bytearray()
            for _ in range(length):
                stream = (stream * 2862933555777941757 + 3037000493) & MASK64
                captured.append((stream >> 56) & 255)
            size = (state >> 9) % (length * 8 + width + 1)
            offset = (state >> 27) % (size + width + 1)
            if width == 32 and index % 3 == 0:
                size |= (state & 0xFFFFFFFF00000000)
                offset |= ((state ^ MASK64) & 0xFFFFFFFF00000000)
            yield row(prefix + "seeded/%d" % index, entry, captured, size, offset)
        for pattern in (0, 255):
            captured = bytes([pattern]) * 4096
            for size, offset in ((32767, 0), (32768, 0), (32768, 32767),
                                 (32769, 0), (32769, 32769)):
                yield row(prefix + "max/%d/%d/%d" % (pattern, size, offset),
                          entry, captured, size, offset)
        captured = bytearray([fill] * 4096)
        captured[-1] ^= 128
        yield row(prefix + "last-admitted-bit", entry, captured, 32768, 0)
        for size, offset in ((0, 0), (MASK64, MASK64), (MASK64 - 1, MASK64),
                             (1 << 63, 1 << 63), (1 << 32, MASK64)):
            yield row(prefix + "empty-fast/%d/%d" % (size, offset),
                      entry, b"", size, offset)
        for length in range(unit):
            yield row(prefix + "short-word/%d" % length, entry, bytes(length), 1, 0)
        for length in (2 * unit - 1, 2 * unit, 2 * unit + 1):
            yield row(prefix + "two-word-capture/%d" % length, entry,
                      bytes([fill]) * length, width + 1, width)
        yield row(prefix + "capture-over-limit", entry, bytes(4097), 0, 0)
        for length in (0, 1, 7, 9, 16, 4096):
            yield row(prefix + "output-shape/%d" % length, entry,
                      bytes([fill]) * unit, width, 0, bytes([165]) * length)
