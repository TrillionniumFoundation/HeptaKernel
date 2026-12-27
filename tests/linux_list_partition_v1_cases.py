# SPDX-License-Identifier: GPL-2.0-only
"""Independent sequence model for complete-ring checked cuts and rotations."""
from __future__ import annotations
import itertools
import random
import struct

OPS = {"cut_position": 3, "rotate_to_front": 2}
EXPORTS = {name: "native_linux_list_" + name + "_v1" for name in OPS}
INVALID = (1 << 64) - 22
BAD_LENGTHS = (0, 1, 15, 17, 65537, 65552, (1 << 64) - 1)
BAD_OFFSETS = (1, 15, 17, 191, 192, 208, 1 << 32, 1 << 63, (1 << 64) - 1)


def model_bytes(size, lists):
    """Serialize sequence membership; never emulate the HIA store schedule."""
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


def case(group, op, args, before, after=None, result=0, *, alignment=0, length=None):
    return {"group": group, "op": op, "args": list(args),
            "before": before.hex(), "after": (before if after is None else after).hex(),
            "result": result, "alignment": alignment,
            "length": len(before) if length is None else length}


def cases():
    for alignment in range(8):
        for size in (2, 3, 5, 17):
            entries = list(range(2, size))
            before = model_bytes(size, {0: entries, 1: []})
            points = sorted({0, len(entries) // 2, len(entries)})
            for count in points:
                entry = 0 if count == 0 else entries[count - 1]
                after = model_bytes(size, {0: entries[count:], 1: entries[:count]})
                yield case("prefix", "cut_position", [16, 0, 16 * entry], before, after, alignment=alignment)
            for index in sorted({0, len(entries) // 2, len(entries) - 1}):
                if 0 <= index < len(entries):
                    after = model_bytes(size, {0: entries[index:] + entries[:index], 1: []})
                    yield case("rotation", "rotate_to_front", [16 * entries[index], 0],
                               before, after, alignment=alignment)

        for seed in range(4):
            size = (12, 24, 64, 128)[seed]
            rng = random.Random(0x975C07 + seed)
            lists = {0: list(range(3, size - 2)), 1: [], 2: []}
            group = f"history/{alignment}/{seed}"
            for step in range(64):
                before = model_bytes(size, lists)
                empty = [head for head, values in lists.items() if not values]
                nonempty = [head for head, values in lists.items() if values]
                result = 0
                if rng.randrange(3):
                    op = "cut_position"
                    if empty:
                        destination = rng.choice(empty)
                        source = rng.choice([head for head in lists if head != destination])
                        values = lists[source]
                        count = rng.choice([0, len(values), rng.randrange(len(values) + 1)])
                        entry = source if count == 0 else values[count - 1]
                        lists[destination] = values[:count]
                        lists[source] = values[count:]
                    else:
                        destination, source = rng.sample(list(lists), 2)
                        entry = rng.choice([source] + lists[source])
                        result = INVALID
                    args = [16 * destination, 16 * source, 16 * entry]
                else:
                    op = "rotate_to_front"
                    head = rng.choice(nonempty)
                    values = lists[head]
                    index = rng.randrange(len(values))
                    entry = values[index]
                    lists[head] = values[index:] + values[:index]
                    args = [16 * entry, 16 * head]
                yield case(group, op, args, before, model_bytes(size, lists), result, alignment=alignment)

    for count in range(5):
        for order in itertools.permutations(range(2, 6), count):
            entries = list(order)
            before = model_bytes(6, {0: entries, 1: []})
            for length in range(count + 1):
                entry = 0 if length == 0 else entries[length - 1]
                after = model_bytes(6, {0: entries[length:], 1: entries[:length]})
                yield case("exhaustive-cut", "cut_position", [16, 0, 16 * entry], before, after)
            for index, entry in enumerate(entries):
                after = model_bytes(6, {0: entries[index:] + entries[:index], 1: []})
                yield case("exhaustive-rotation", "rotate_to_front", [16 * entry, 0], before, after)

    for alignment in (0, 7):
        size = 4096
        entries = list(range(2, size))
        before = model_bytes(size, {0: entries, 1: []})
        for count in (0, 1, len(entries) // 2, len(entries)):
            entry = 0 if count == 0 else entries[count - 1]
            after = model_bytes(size, {0: entries[count:], 1: entries[:count]})
            yield case("maximum-cut", "cut_position", [16, 0, 16 * entry], before, after, alignment=alignment)
        entries = list(range(1, size))
        before = model_bytes(size, {0: entries})
        for index in (0, len(entries) // 2, len(entries) - 1):
            after = model_bytes(size, {0: entries[index:] + entries[:index]})
            yield case("maximum-rotation", "rotate_to_front", [16 * entries[index], 0],
                       before, after, alignment=alignment)

    base = model_bytes(12, {0: [3, 4, 5, 6], 1: [], 2: [7, 8]})
    good = {"cut_position": [16, 0, 64], "rotate_to_front": [80, 0]}
    for op, args in good.items():
        for index in range(len(args)):
            for bad in BAD_OFFSETS:
                changed = args.copy()
                changed[index] = bad
                yield case("invalid-offset", op, changed, base, result=INVALID)
        for length in BAD_LENGTHS:
            yield case("invalid-length", op, args, base, result=INVALID, length=length)
        for node in (0, 3, 4, 5, 6):
            for field in (0, 8):
                at = node * 16 + field
                for wrong in (1, 192, 1 << 63, 16, 32):
                    if struct.unpack_from("<Q", base, at)[0] == wrong:
                        continue
                    corrupt = bytearray(base)
                    struct.pack_into("<Q", corrupt, at, wrong)
                    yield case("source-corrupt", op, args, bytes(corrupt), result=INVALID)
    for at in (16, 24):
        for wrong in (0, 1, 32, 192, 1 << 63):
            corrupt = bytearray(base)
            struct.pack_into("<Q", corrupt, at, wrong)
            yield case("destination-corrupt", "cut_position", good["cut_position"], bytes(corrupt), result=INVALID)
    for args in ([0, 0, 64], [64, 0, 64], [32, 0, 64], [16, 0, 16]):
        yield case("destination-alias", "cut_position", args, base, result=INVALID)
    for missing in (32, 112, 144):
        yield case("missing-entry", "cut_position", [16, 0, missing], base, result=INVALID)
        yield case("missing-entry", "rotate_to_front", [missing, 0], base, result=INVALID)
    yield case("head-is-not-entry", "rotate_to_front", [0, 0], base, result=INVALID)
    empty = model_bytes(3, {0: [], 1: []})
    yield case("empty-membership", "cut_position", [16, 0, 32], empty, result=INVALID)
    yield case("empty-membership", "rotate_to_front", [32, 0], empty, result=INVALID)
    deep = bytearray(model_bytes(12, {0: [3, 4, 5, 6, 7, 8, 9], 1: []}))
    struct.pack_into("<Q", deep, 8 * 16, 192)
    for op, args in (("cut_position", [16, 0, 64]), ("cut_position", [16, 0, 0]),
                     ("rotate_to_front", [64, 0]), ("rotate_to_front", [48, 0])):
        yield case("corrupt-after-target", op, args, bytes(deep), result=INVALID)


def expected_record(index, item):
    prefix = b"\xa5" * (32 + item["alignment"])
    suffix = b"\x5a" * 32
    return {"index": index, "group": item["group"], "op": item["op"], "args": item["args"],
            "length": item["length"], "alignment": item["alignment"], "result": item["result"],
            "before": (prefix + bytes.fromhex(item["before"]) + suffix).hex(),
            "after": (prefix + bytes.fromhex(item["after"]) + suffix).hex()}
