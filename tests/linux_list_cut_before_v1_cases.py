# SPDX-License-Identifier: GPL-2.0-only
"""Independent sequence semantics for checked native Linux list_cut_before."""
from __future__ import annotations
import itertools
import random
import struct

OPS = {"cut_before": 3}
EXPORTS = {"cut_before": "native_linux_list_cut_before_v1"}
INVALID = (1 << 64) - 22
BAD_LENGTHS = (0, 1, 15, 17, 65537, 65552, (1 << 64) - 1)
BAD_OFFSETS = (1, 15, 17, 191, 192, 208, 1 << 32, 1 << 63, (1 << 64) - 1)


def model_bytes(size, lists):
    """Serialize disjoint sequences without following the subject's write order."""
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


def case(group, args, before, after=None, result=0, *, alignment=0, length=None):
    return {"group": group, "op": "cut_before", "args": list(args),
            "before": before.hex(), "after": (before if after is None else after).hex(),
            "result": result, "alignment": alignment,
            "length": len(before) if length is None else length}


def prefix_case(group, size, lists, destination, source, count, *, alignment=0):
    values = lists[source]
    assert not lists[destination] and destination != source and 0 <= count <= len(values)
    entry = source if count == len(values) else values[count]
    changed = {head: list(items) for head, items in lists.items()}
    changed[destination] = values[:count]
    changed[source] = values[count:]
    return case(group, [16 * destination, 16 * source, 16 * entry],
                model_bytes(size, lists), model_bytes(size, changed), alignment=alignment)


def cases():
    for alignment in range(8):
        for size in (2, 3, 5, 17):
            entries = list(range(2, size))
            for count in sorted({0, len(entries) // 2, len(entries)}):
                yield prefix_case("prefix", size, {0: entries, 1: []}, 1, 0, count,
                                  alignment=alignment)
        shuffled = {5: [1, 7, 0, 11, 3], 9: [], 8: [2, 4]}
        for count in range(6):
            yield prefix_case("nonzero-heads", 12, shuffled, 9, 5, count,
                              alignment=alignment)
        for seed in range(4):
            size = (12, 24, 64, 128)[seed]
            rng = random.Random(0xBEF040 + seed)
            entries = list(range(4, size - 2))
            rng.shuffle(entries)
            lists = {0: entries, 1: [], 2: [], 3: []}
            group = f"history/{alignment}/{seed}"
            for step in range(64):
                before = model_bytes(size, lists)
                empty = [head for head, values in lists.items() if not values]
                result = 0
                if empty:
                    destination = rng.choice(empty)
                    source = rng.choice([head for head in lists if head != destination])
                    values = lists[source]
                    count = rng.choice([0, len(values), rng.randrange(len(values) + 1)])
                    entry = source if count == len(values) else values[count]
                    lists[destination] = values[:count]
                    lists[source] = values[count:]
                else:
                    destination, source = rng.sample(list(lists), 2)
                    entry = rng.choice([source] + lists[source])
                    result = INVALID
                args = [16 * destination, 16 * source, 16 * entry]
                yield case(group, args, before, model_bytes(size, lists), result,
                           alignment=alignment)

    for count in range(5):
        for order in itertools.permutations(range(2, 6), count):
            entries = list(order)
            for length in range(count + 1):
                yield prefix_case("exhaustive-prefix", 6, {0: entries, 1: []}, 1, 0, length)

    for alignment in (0, 7):
        entries = list(range(2, 4096))
        for count in (0, 1, len(entries) // 2, len(entries) - 1, len(entries)):
            yield prefix_case("maximum-prefix", 4096, {0: entries, 1: []}, 1, 0, count,
                              alignment=alignment)

    # Bytes in unused slots have no list role and must be ignored and preserved.
    for alignment in range(8):
        for count in range(4):
            lists = {3: [0, 15, 6], 8: []}
            item = prefix_case("unrelated-bytes", 16, lists, 8, 3, count, alignment=alignment)
            before, after = bytearray.fromhex(item["before"]), bytearray.fromhex(item["after"])
            rng = random.Random(0xE17 + count)
            for node in set(range(16)) - {0, 3, 6, 8, 15}:
                noise = bytes(rng.randrange(256) for _ in range(16))
                before[16 * node:16 * (node + 1)] = noise
                after[16 * node:16 * (node + 1)] = noise
            item.update(before=before.hex(), after=after.hex())
            yield item

    base = model_bytes(12, {0: [3, 4, 5, 6], 1: [], 2: [7, 8]})
    good = [16, 0, 64]
    for index in range(len(good)):
        for bad in BAD_OFFSETS:
            changed = good.copy()
            changed[index] = bad
            yield case("invalid-offset", changed, base, result=INVALID)
    for length in BAD_LENGTHS:
        yield case("invalid-length", good, base, result=INVALID, length=length)
    for node in (0, 3, 4, 5, 6):
        for field in (0, 8):
            at = node * 16 + field
            for wrong in (1, 192, 1 << 63, 16, 32):
                if struct.unpack_from("<Q", base, at)[0] == wrong:
                    continue
                corrupt = bytearray(base)
                struct.pack_into("<Q", corrupt, at, wrong)
                yield case("source-corrupt", good, bytes(corrupt), result=INVALID)
    for at in (16, 24):
        for wrong in (0, 1, 32, 192, 1 << 63):
            corrupt = bytearray(base)
            struct.pack_into("<Q", corrupt, at, wrong)
            yield case("destination-corrupt", good, bytes(corrupt), result=INVALID)
    for args in ([0, 0, 64], [64, 0, 64], [32, 0, 64], [16, 0, 16]):
        yield case("destination-alias", args, base, result=INVALID)
    for missing in (32, 112, 144):
        yield case("missing-entry", [16, 0, missing], base, result=INVALID)
    empty = model_bytes(3, {0: [], 1: []})
    yield case("empty-membership", [16, 0, 32], empty, result=INVALID)
    deep = bytearray(model_bytes(12, {0: [3, 4, 5, 6, 7, 8, 9], 1: []}))
    struct.pack_into("<Q", deep, 8 * 16, 192)
    for entry in (64, 0, 48):
        yield case("corrupt-after-target", [16, 0, entry], bytes(deep), result=INVALID)
    nonempty = model_bytes(8, {0: [3, 4], 1: [5, 6], 2: []})
    for entry in (0, 48, 64):
        yield case("nonempty-destination", [16, 0, entry], nonempty, result=INVALID)


def expected_record(index, item):
    prefix = b"\xa5" * (32 + item["alignment"])
    suffix = b"\x5a" * 32
    return {"index": index, "group": item["group"], "op": item["op"], "args": item["args"],
            "length": item["length"], "alignment": item["alignment"], "result": item["result"],
            "before": (prefix + bytes.fromhex(item["before"]) + suffix).hex(),
            "after": (prefix + bytes.fromhex(item["after"]) + suffix).hex()}
