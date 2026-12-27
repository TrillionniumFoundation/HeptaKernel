# SPDX-License-Identifier: GPL-2.0-only
"""Independent sequence model and cases for checked list replacement/rotation."""
from __future__ import annotations
import random
import struct

OPS = {"replace_init": 2, "rotate_left": 1}
EXPORTS = {name: "native_linux_list_" + name + "_v1" for name in OPS}
INVALID = (1 << 64) - 22
BAD_LENGTHS = (0, 1, 15, 17, 65537, 65552, (1 << 64) - 1)
BAD_OFFSETS = (1, 15, 17, 127, 128, 144, 1 << 32, 1 << 63, (1 << 64) - 1)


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
        for size in (1, 2, 3, 4, 17, 4096):
            head = size - 1
            empty = model_bytes(size, {head: []})
            yield case("empty", "rotate_left", [head * 16], empty, alignment=alignment)
            if size >= 2:
                singleton = model_bytes(size, {head: [0]})
                yield case("singleton", "rotate_left", [head * 16], singleton, alignment=alignment)
                yield case("detached", "replace_init", [0, head * 16], empty, alignment=alignment)
            if size >= 3:
                before = model_bytes(size, {head: [0, 1]})
                after = model_bytes(size, {head: [1, 0]})
                yield case("two-entry", "rotate_left", [head * 16], before, after, alignment=alignment)
                before = model_bytes(size, {head: [0]})
                after = model_bytes(size, {head: [1]})
                yield case("single-replacement", "replace_init", [0, 16], before, after, alignment=alignment)
        for seed in range(4):
            size = (14, 30, 64, 96)[seed]
            rng = random.Random(0x975FE3 + seed)
            split = size // 3
            lists = {0: list(range(2, split)), 1: list(range(split, 2 * split))}
            group = f"history/{alignment}/{seed}"
            for _ in range(96):
                before = model_bytes(size, lists)
                attached = [n for entries in lists.values() for n in entries]
                detached = sorted(set(range(2, size)) - set(attached))
                if rng.randrange(3) == 0:
                    op = "rotate_left"
                    head = rng.randrange(2)
                    lists[head] = lists[head][1:] + lists[head][:1]
                    args = [16 * head]
                else:
                    op = "replace_init"
                    old = rng.choice(detached if rng.randrange(4) == 0 else attached)
                    new = rng.choice([node for node in detached if node != old])
                    for head, entries in lists.items():
                        if old in entries:
                            entries[entries.index(old)] = new
                    args = [16 * old, 16 * new]
                yield case(group, op, args, before, model_bytes(size, lists), alignment=alignment)

    for size in (5, 17, 4096):
        entries = list(range(1, size - 1))
        for index in sorted({0, len(entries) // 2, len(entries) - 1}):
            old, new = entries[index], size - 1
            after_entries = entries.copy()
            after_entries[index] = new
            yield case("ring-position", "replace_init", [16 * old, 16 * new],
                       model_bytes(size, {0: entries}), model_bytes(size, {0: after_entries}))
        yield case("replace-anchor", "replace_init", [0, 16 * (size - 1)],
                   model_bytes(size, {0: entries}), model_bytes(size, {size - 1: entries}))
        yield case("full-rotation", "rotate_left", [0],
                   model_bytes(size, {0: list(range(1, size))}),
                   model_bytes(size, {0: list(range(2, size)) + [1]}))

    base = model_bytes(8, {0: [2, 3, 4], 1: [5]})
    good = {"replace_init": [48, 112], "rotate_left": [0]}
    for op, args in good.items():
        for index in range(len(args)):
            for bad in BAD_OFFSETS:
                changed = args.copy()
                changed[index] = bad
                yield case("invalid-offset", op, changed, base, result=INVALID)
        for length in BAD_LENGTHS:
            yield case("invalid-length", op, args, base, result=INVALID, length=length)
    checked_words = {"replace_init": [48, 56, 72, 32, 112, 120],
                     "rotate_left": [0, 8, 32, 40, 56, 64]}
    for op, locations in checked_words.items():
        for at in locations:
            for wrong in (1, 128, 1 << 63, 0, 16, 80):
                if struct.unpack_from("<Q", base, at)[0] == wrong:
                    continue
                corrupt = bytearray(base)
                struct.pack_into("<Q", corrupt, at, wrong)
                yield case("corrupt-link", op, good[op], bytes(corrupt), result=INVALID)
    for node in (0, 16, 48, 112):
        yield case("same-node", "replace_init", [node, node], base, result=INVALID)
    for new in (0, 16, 32, 64, 80):
        yield case("linked-new", "replace_init", [48, new], base, result=INVALID)


def expected_record(index, item):
    prefix = b"\xa5" * (32 + item["alignment"])
    suffix = b"\x5a" * 32
    return {"index": index, "group": item["group"], "op": item["op"], "args": item["args"],
            "length": item["length"], "alignment": item["alignment"], "result": item["result"],
            "before": (prefix + bytes.fromhex(item["before"]) + suffix).hex(),
            "after": (prefix + bytes.fromhex(item["after"]) + suffix).hex()}
