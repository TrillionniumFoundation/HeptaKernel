# SPDX-License-Identifier: GPL-2.0-only
"""Independent sequence model and deterministic cases for native HIA lists."""
from __future__ import annotations
import random
import struct

OPS = {"init": 1, "add": 2, "add_tail": 2, "del_init": 1,
       "move_tail": 2, "splice_tail_init": 2, "empty": 1}
EXPORTS = {name: "native_linux_list_" + name + "_v1" for name in OPS}
INVALID = (1 << 64) - 22


def model_bytes(size, lists):
    """Serialize sequence membership without simulating the implementation's writes."""
    links = {n: (n, n) for n in range(size)}
    present = set(lists)
    for head, entries in lists.items():
        assert not present.intersection(entries) and len(set(entries)) == len(entries)
        present.update(entries)
        ring = [head] + entries
        for i, node in enumerate(ring):
            links[node] = (ring[(i + 1) % len(ring)], ring[(i - 1) % len(ring)])
    return b"".join(struct.pack("<QQ", 16 * links[n][0], 16 * links[n][1]) for n in range(size))


def case(group, op, args, before, after=None, result=0, *, alignment=0, length=None):
    return {"group": group, "op": op, "args": list(args), "before": before.hex(),
            "after": (before if after is None else after).hex(), "result": result,
            "alignment": alignment, "length": len(before) if length is None else length}


def cases():
    for alignment in range(8):
        for size in (1, 2, 17, 64, 4096):
            payload = bytes((i * 37 + 11) & 255 for i in range(size * 16))
            for node in sorted({0, size // 2, size - 1}):
                expected = bytearray(payload)
                struct.pack_into("<QQ", expected, node * 16, node * 16, node * 16)
                yield case("init", "init", [node * 16], payload, bytes(expected), alignment=alignment)
        for seed in range(6):
            rng = random.Random(0xC0FFEE + seed)
            size = (8, 17, 64)[seed % 3]
            lists = {0: [], 1: [], 2: []}
            group = f"history/{alignment}/{seed}"
            for _ in range(200):
                before = model_bytes(size, lists)
                nodes = [n for entries in lists.values() for n in entries]
                detached = sorted(set(range(3, size)) - set(nodes))
                op = rng.choice(list(OPS)[1:])
                head = rng.randrange(3)
                result = 0
                if op in ("add", "add_tail"):
                    if not detached:
                        op = "del_init"
                    else:
                        node = rng.choice(detached)
                        lists[head].insert(0 if op == "add" else len(lists[head]), node)
                        args = [16 * node, 16 * head]
                if op == "del_init":
                    node = rng.randrange(3, size)
                    for entries in lists.values():
                        if node in entries:
                            entries.remove(node)
                    args = [16 * node]
                elif op == "move_tail":
                    node = rng.randrange(3, size)
                    for entries in lists.values():
                        if node in entries:
                            entries.remove(node)
                    lists[head].append(node)
                    args = [16 * node, 16 * head]
                elif op == "splice_tail_init":
                    source = rng.choice([n for n in range(3) if n != head])
                    lists[head].extend(lists[source])
                    lists[source].clear()
                    args = [16 * source, 16 * head]
                elif op == "empty":
                    args, result = [16 * head], int(not lists[head])
                yield case(group, op, args, before, model_bytes(size, lists), result, alignment=alignment)
    before = model_bytes(4096, {0: list(range(2, 4096)), 1: []})
    after = model_bytes(4096, {0: [], 1: list(range(2, 4096))})
    yield case("full-ring", "splice_tail_init", [0, 16], before, after)
    base = model_bytes(8, {0: [3, 4], 1: [5, 6], 2: []})
    good = {"init": [112], "add": [112, 0], "add_tail": [112, 0],
            "del_init": [48], "move_tail": [48, 16], "splice_tail_init": [0, 16], "empty": [0]}
    for op, args in good.items():
        for at in range(len(args)):
            for bad in (1, 15, 17, 127, 128, 144, 1 << 32, 1 << 63, (1 << 64) - 1):
                invalid = args.copy()
                invalid[at] = bad
                yield case("invalid-offset", op, invalid, base, result=INVALID)
        for length in (0, 1, 15, 17, 65537, 65552, (1 << 64) - 1):
            yield case("invalid-length", op, args, base, result=INVALID, length=length)
    relevant = {"add": [0, 8, 56, 64, 112, 120], "add_tail": [0, 8, 56, 64, 112, 120],
                "del_init": [48, 56, 0, 72], "move_tail": [48, 56, 0, 72, 16, 24, 88, 96],
                "splice_tail_init": [0, 8, 56, 64, 16, 24, 88, 96], "empty": [0, 8, 56, 64]}
    for op, locations in relevant.items():
        for at in locations:
            for wrong in (1, 128, 1 << 63):
                corrupt = bytearray(base)
                struct.pack_into("<Q", corrupt, at, wrong)
                yield case("corrupt-link", op, good[op], bytes(corrupt), result=INVALID)
    for op in ("add", "add_tail", "move_tail", "splice_tail_init"):
        yield case("self-argument", op, [0, 0], base, result=INVALID)
    for op in ("add", "add_tail"):
        yield case("already-linked", op, [48, 16], base, result=INVALID)
    yield case("same-cycle", "splice_tail_init", [0, 48], base, result=INVALID)
    deep = bytearray(model_bytes(10, {0: [3, 4, 5, 6, 7], 1: [8], 2: []}))
    struct.pack_into("<Q", deep, 5 * 16, 65536)
    yield case("interior-corruption", "splice_tail_init", [0, 16], bytes(deep), result=INVALID)


def expected_record(index, item):
    prefix = b"\xa5" * (32 + item["alignment"])
    suffix = b"\x5a" * 32
    return {"index": index, "group": item["group"], "op": item["op"], "args": item["args"],
            "length": item["length"], "alignment": item["alignment"], "result": item["result"],
            "before": (prefix + bytes.fromhex(item["before"]) + suffix).hex(),
            "after": (prefix + bytes.fromhex(item["after"]) + suffix).hex()}
