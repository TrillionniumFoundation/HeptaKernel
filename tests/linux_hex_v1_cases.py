#!/usr/bin/env python3
"""Deterministic finite complete-arena inputs; no reference, HIA or VM import."""
MASK64 = (1 << 64) - 1
ENTRIES = ("native_linux_hex_to_bin_v1", "native_linux_hex2bin_v1", "native_linux_bin2hex_v1")


def row(label, entry, data, words):
    return {"label": label, "entry": ENTRIES[entry], "arena_hex": bytes(data).hex(),
            "raw_words": [str(value) for value in words]}


def selected_cases():
    for byte in range(256):
        for high, name in ((0, "low"), (1 << 32, "bit32"), (MASK64 ^ 255, "upper56")):
            yield row("scalar/%s/%d" % (name, byte), 0, (), (high | byte,))
    for byte in range(256):
        yield row("decode/high-byte/%d" % byte, 1, (byte, 48, 165, 90), (2, 0, 1))
        yield row("decode/low-byte/%d" % byte, 1, (49, byte, 165, 90), (2, 0, 1))
        yield row("encode/all-byte/%d" % byte, 2, (byte, 90, 165, 91, 92), (2, 0, 1))
    chars = "0123456789ABCDEFabcdef"
    for a in chars:
        for b in chars:
            yield row("decode/valid-pair/" + a + b, 1, (ord(a), ord(b), 165, 90), (2, 0, 1))
    counts = (0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 127, 255, 1024, 2048)
    for entry in (1, 2):
        for count in counts:
            for layout in range(5):
                src_span = 2 * count if entry == 1 else count
                dst_span = count if entry == 1 else 2 * count
                if layout == 0:
                    src, dst = 1, src_span + 3
                elif layout == 1:
                    dst, src = 1, dst_span + 3
                elif layout == 2:
                    dst, src = 2, 1
                elif layout == 3:
                    dst, src = 1, 2
                else:
                    dst = src = 1
                length = max(dst + dst_span, src + src_span) + 7
                data = bytes(ord("0aF19B"[i % 6]) if entry == 1 else
                             (i * 37 + count * 3 + layout) & 255 for i in range(length))
                yield row("grid/%d/%d/%d" % (entry, count, layout), entry, data, (dst, src, count))
    for count in (2, 3, 7, 16, 31):
        for at in range(count):
            for half in range(2):
                data = bytearray([90]) * (3 * count + 8)
                for i in range(2 * count):
                    data[1 + i] = 49 if i % 2 else 52
                data[1 + 2 * at + half] = 103 if half else 47
                yield row("partial/%d/%d/%d" % (count, at, half), 1, data, (2 * count + 3, 1, count))
    for entry in (1, 2):
        for count in range(1, 7):
            for dst in range(9):
                for src in range(9):
                    length = max(dst + (count if entry == 1 else 2 * count),
                                 src + (2 * count if entry == 1 else count)) + 3
                    data = bytes((49 if i % 2 else 51) if entry == 1 else
                                 (i * 71 + 19) & 255 for i in range(length))
                    yield row("overlap/%d/%d/%d/%d" % (entry, count, dst, src), entry, data, (dst, src, count))
    triples = ((MASK64, MASK64, 0), (MASK64, 0, 1), (0, MASK64, 1), (0, 0, 0),
               (0, 0, 2049), (0, 0, (1 << 32) + 1), (0, 0, MASK64),
               (1, 0, 1), (0, 1, 1), (1 << 32, 0, 1), (0, 1 << 63, 1))
    for entry in (1, 2):
        for length in (0, 1, 2, 3, 4096, 8192, 8193):
            for index, words in enumerate(triples):
                yield row("boundary/%d/%d/%d" % (entry, length, index), entry, bytes([49]) * length, words)
    for half in range(2):
        data = bytearray([49]) * 6144
        data[4094 + half] = 47
        yield row("last-pair-invalid/%d" % half, 1, data, (4096, 0, 2048))
