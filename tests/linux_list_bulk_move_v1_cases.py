# SPDX-License-Identifier: GPL-2.0-only
"""Sequence-based oracle for checked complete-ring list_bulk_move_tail."""
from __future__ import annotations

import itertools
import random
import struct

OPS = {"bulk_move_tail": 3}
EXPORTS = {"bulk_move_tail": "native_linux_list_bulk_move_tail_v1"}
INVALID = (1 << 64) - 22
BAD_LENGTHS = (0, 1, 15, 17, 65537, 65552, (1 << 64) - 1)
BAD_OFFSETS = (1, 15, 17, 191, 192, 208, 1 << 32, 1 << 63, (1 << 64) - 1)


def model_bytes(size, lists):
    """Serialize sequence membership independently of the subject store order."""
    links = {n: (n, n) for n in range(size)}
    present = set(lists)
    assert all(0 <= n < size for n in present)
    for head, entries in lists.items():
        assert len(set(entries)) == len(entries)
        assert not present.intersection(entries)
        assert all(0 <= n < size for n in entries)
        present.update(entries)
        ring = [head] + entries
        for index, node in enumerate(ring):
            links[node] = (ring[(index + 1) % len(ring)], ring[index - 1])
    return b"".join(struct.pack("<QQ", 16 * links[n][0], 16 * links[n][1])
                    for n in range(size))


def moved(entries, first_index, last_index):
    assert 0 <= first_index <= last_index < len(entries)
    return (entries[:first_index] + entries[last_index + 1:]
            + entries[first_index:last_index + 1])


def case(group, args, before, after=None, result=0, *, alignment=0, length=None):
    return {"group": group, "op": "bulk_move_tail", "args": list(args),
            "before": before.hex(), "after": (before if after is None else after).hex(),
            "result": result, "alignment": alignment,
            "length": len(before) if length is None else length}


def cases():
    for alignment in range(8):
        for size in (2, 3, 5, 17):
            for head in sorted({0, size // 2, size - 1}):
                entries = [n for n in range(size) if n != head]
                before = model_bytes(size, {head: entries})
                for left, right in sorted({(0, 0), (0, len(entries) - 1),
                        (len(entries) // 2, len(entries) - 1),
                        (len(entries) // 2, len(entries) // 2)}):
                    after = model_bytes(size, {head: moved(entries, left, right)})
                    yield case("interval", [16 * head, 16 * entries[left],
                        16 * entries[right]], before, after, alignment=alignment)

        for seed in range(4):
            size = (12, 24, 64, 128)[seed]
            rng = random.Random(0xB01C0E + seed)
            head = (0, 7, 63, 31)[seed]
            entries = [n for n in range(size) if n != head]
            rng.shuffle(entries)
            group = f"history/{alignment}/{seed}"
            for step in range(64):
                before = model_bytes(size, {head: entries})
                left, right = rng.randrange(len(entries)), rng.randrange(len(entries))
                args = [16 * head, 16 * entries[left], 16 * entries[right]]
                result = 0
                if left <= right:
                    entries = moved(entries, left, right)
                else:
                    result = INVALID
                yield case(group, args, before, model_bytes(size, {head: entries}),
                           result, alignment=alignment)

    # Every ordered/reversed endpoint pair on every permutation of up to four
    # entries, with three independent head locations and unused detached nodes.
    for head in (0, 2, 5):
        pool = [n for n in range(6) if n != head][:4]
        for count in range(1, 5):
            for order in itertools.permutations(pool, count):
                entries = list(order)
                before = model_bytes(6, {head: entries})
                for left, first in enumerate(entries):
                    for right, last in enumerate(entries):
                        valid = left <= right
                        after = model_bytes(6, {head: moved(entries, left, right)}) if valid else before
                        yield case("exhaustive-pair", [16 * head, 16 * first, 16 * last],
                                   before, after, 0 if valid else INVALID)

    for alignment in (0, 7):
        size = 4096
        for head in (0, 4095):
            entries = [n for n in range(size) if n != head]
            before = model_bytes(size, {head: entries})
            for left, right in ((0, 0), (0, 2047), (2047, 3000), (2047, 4094),
                                (0, 4094), (4094, 4094)):
                after = model_bytes(size, {head: moved(entries, left, right)})
                yield case("maximum", [16 * head, 16 * entries[left], 16 * entries[right]],
                           before, after, alignment=alignment)

    base = model_bytes(12, {0: [3, 4, 5, 6, 7, 8, 9], 1: [], 2: [10, 11]})
    good = [0, 48, 64]
    for index in range(3):
        for bad in BAD_OFFSETS:
            args = good.copy()
            args[index] = bad
            yield case("invalid-offset", args, base, result=INVALID)
    for length in BAD_LENGTHS:
        yield case("invalid-length", good, base, result=INVALID, length=length)
    for node in (0, 3, 4, 5, 6, 7, 8, 9):
        for field in (0, 8):
            at = 16 * node + field
            for wrong in (1, 192, 1 << 63, 16, 32, 16 * node):
                if struct.unpack_from("<Q", base, at)[0] == wrong:
                    continue
                corrupt = bytearray(base)
                struct.pack_into("<Q", corrupt, at, wrong)
                yield case("source-corrupt", good, bytes(corrupt), result=INVALID)
    for args in ([0, 0, 64], [0, 48, 0], [0, 0, 0], [0, 96, 64], [0, 144, 48]):
        yield case("head-or-order", args, base, result=INVALID)
    for missing in (16, 32, 160, 176):
        yield case("missing-first", [0, missing, 64], base, result=INVALID)
        yield case("missing-last", [0, 48, missing], base, result=INVALID)
        yield case("foreign-singleton", [0, missing, missing], base, result=INVALID)
    for args in ([0, 16, 16], [0, 16, 32], [16, 0, 32]):
        yield case("empty-membership", args, model_bytes(3, {0: [], 1: [], 2: []}), result=INVALID)
    yield case("minimum-head", [0, 0, 0], model_bytes(1, {0: []}), result=INVALID)

    # A malformed node strictly beyond both endpoints must prevent publication,
    # including requests which would otherwise be no-ops.
    for field, wrong in ((0, 192), (8, 16), (0, 16 * 8)):
        corrupt = bytearray(base)
        struct.pack_into("<Q", corrupt, 16 * 8 + field, wrong)
        for args in ([0, 48, 64], [0, 48, 144], [0, 144, 144]):
            yield case("corrupt-after-endpoints", args, bytes(corrupt), result=INVALID)

    # An unrelated damaged detached slot is outside the designated ring.
    unrelated = bytearray(base)
    struct.pack_into("<QQ", unrelated, 16, (1 << 64) - 1, 1)
    after = bytearray(model_bytes(12, {0: [5, 6, 7, 8, 9, 3, 4], 1: [], 2: [10, 11]}))
    after[16:32] = unrelated[16:32]
    yield case("unrelated-storage", good, bytes(unrelated), bytes(after))


def expected_record(index, item):
    prefix = b"\xa5" * (32 + item["alignment"])
    suffix = b"\x5a" * 32
    return {"index": index, "group": item["group"], "op": item["op"], "args": item["args"],
            "length": item["length"], "alignment": item["alignment"], "result": item["result"],
            "before": (prefix + bytes.fromhex(item["before"]) + suffix).hex(),
            "after": (prefix + bytes.fromhex(item["after"]) + suffix).hex()}
