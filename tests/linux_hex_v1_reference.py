#!/usr/bin/env python3
"""Independent live-memory value model of the declared bounded Linux hex profile."""
MASK64 = (1 << 64) - 1
INVALID_CHARACTER = MASK64 - 21
CALLER_REFUSAL = MASK64 - 255
EXPORTS = ("native_linux_hex_to_bin_v1", "native_linux_hex2bin_v1", "native_linux_bin2hex_v1")
ALPHABET = b"0123456789abcdef"


def digit(byte):
    if type(byte) is not int or not 0 <= byte < 256:
        raise ValueError("exact unsigned byte")
    symbol = bytes((byte,))
    for alphabet in (b"0123456789", b"abcdef", b"ABCDEF"):
        at = alphabet.find(symbol)
        if at >= 0:
            return at if len(alphabet) == 10 else at + 10
    return -1


def hex_reference(entry, arena, *raw_words):
    if type(entry) is not str or entry not in EXPORTS or type(arena) not in (bytes, bytearray):
        raise ValueError("exact entry and complete byte arena")
    arity = 1 if entry == EXPORTS[0] else 3
    if len(raw_words) != arity or any(type(v) is not int or not 0 <= v <= MASK64 for v in raw_words):
        raise ValueError("complete raw unsigned64 carriers; bool and float refused")
    before = bytes(arena)
    after = bytearray(before)
    events = []
    completed = 0
    spans = None
    def result(value, path, admitted):
        return {"return": value, "after_hex": bytes(after).hex(), "path": path,
                "admitted": admitted, "completed": completed, "declared_spans": spans,
                "memory_events": list(events)}
    if entry == EXPORTS[0]:
        if before:
            raise ValueError("scalar entry has no arena")
        value = digit(raw_words[0] % 256)
        return result(value % (1 << 64), "scalar", True)
    dst, src, count = raw_words
    if len(before) > 8192:
        return result(CALLER_REFUSAL, "capture", False)
    if count == 0:
        spans = {"source": 0, "destination": 0}
        return result(0 if entry == EXPORTS[1] else dst, "zero-count", True)
    if count > 2048:
        return result(CALLER_REFUSAL, "count", False)
    decode = entry == EXPORTS[1]
    spans = {"source": 2 * count if decode else count,
             "destination": count if decode else 2 * count}
    if dst > len(before) or src > len(before):
        return result(CALLER_REFUSAL, "offset", False)
    if spans["destination"] > len(before) - dst or spans["source"] > len(before) - src:
        return result(CALLER_REFUSAL, "extent", False)
    def read(index):
        value = after[index]
        events.append(("load", index, value))
        return value
    def write(index, value):
        after[index] = value
        events.append(("store", index, value))
    if decode:
        for index in range(count):
            high = digit(read(src + 2 * index))
            if high < 0:
                return result(INVALID_CHARACTER, "invalid-high", True)
            low = digit(read(src + 2 * index + 1))
            if low < 0:
                return result(INVALID_CHARACTER, "invalid-low", True)
            write(dst + index, high * 16 + low)
            completed += 1
        return result(0, "decoded", True)
    for index in range(count):
        value = read(src + index)
        write(dst + 2 * index, ALPHABET[value // 16])
        write(dst + 2 * index + 1, ALPHABET[value % 16])
        completed += 1
    return result(dst + 2 * count, "encoded", True)
