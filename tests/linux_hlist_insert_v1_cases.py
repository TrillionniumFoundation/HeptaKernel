#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Sequence insertion oracle for the separate HIA relative hlist owner."""
from __future__ import annotations
import itertools
import random
import linux_hlist_v1_cases as base

INVALID = base.INVALID
OPS = {"add_before": 3, "add_behind": 3}
EXPORTS = {op: "native_linux_hlist_" + op + "_v1" for op in OPS}
expected_record = base.expected_record

def reference(op, before, length, args):
    data = bytearray(before)
    if any(not base.valid(length, value) for value in args) or len(set(args)) != 3:
        return INVALID, bytes(data)
    new, neighbor, head = args
    if data[new:new + 16] != bytes(16):
        return INVALID, bytes(data)
    try:
        nodes = base.sequence(data, length, head)
    except ValueError:
        return INVALID, bytes(data)
    if neighbor not in nodes or new in nodes:
        return INVALID, bytes(data)
    position = nodes.index(neighbor) + (op == "add_behind")
    if op not in OPS:
        raise ValueError(op)
    nodes.insert(position, new)
    base.serialize(data, head, nodes)
    return 0, bytes(data)

def case(group, op, before, args, length=None, alignment=0):
    length = len(before) if length is None else length
    result, after = reference(op, before, length, tuple(args))
    return dict(group=group, op=op, arena=before.hex(), after=after.hex(), length=length,
                args=list(args), result=result, alignment=alignment)

def cases():
    # All insertion points in every ordering of four nodes, with all possible
    # physical byte alignments. Offset80 is the new, detached slot.
    for alignment in range(8):
        for sequence in itertools.permutations((32, 48, 64, 96)):
            before = base.arena(128, lists=((0, sequence),))
            for neighbor in sequence:
                for op in OPS:
                    yield case("permutations", op, before, (80, neighbor, 0), alignment=alignment)
    # Reuse the actual allocation through mixed relative insertions.
    for alignment in range(8):
        for seed in range(8):
            group = "history/%d/%d" % (alignment, seed)
            rng = random.Random(0x484C494E + seed)
            nodes = list(range(48, 528, 16))
            rng.shuffle(nodes)
            sequence = [32]
            data = base.arena(528, lists=((0, sequence),))
            for step, new in enumerate(nodes):
                neighbor = rng.choice(sequence)
                op = rng.choice(tuple(OPS))
                item = case(group, op, data, (new, neighbor, 0), alignment=alignment)
                yield item
                data = bytes.fromhex(item["after"])
                sequence.insert(sequence.index(neighbor) + (op == "add_behind"), new)
                if step % 5 == 0:
                    # A duplicate insertion must leave the retained buffer intact.
                    item = case(group, op, data, (new, neighbor, 0), alignment=alignment)
                    yield item
                    data = bytes.fromhex(item["after"])
    before = base.arena(128, lists=((0, (32, 48, 64)),))
    for op in OPS:
        for args in ((80, 32, 0), (80, 48, 0), (80, 64, 0), (80, 96, 0),
                     (80, 48, 16), (32, 48, 0), (80, 80, 0), (0, 48, 0), (80, 0, 0)):
            yield case("membership-and-alias", op, before, args)
        for length in (0, 1, 15, 17, 65535, 65537, 65552, base.MASK):
            yield case("invalid-view", op, before, (80, 48, 0), length=length)
        for index in range(3):
            for invalid in (1, 8, 15, 127, 128, 1 << 63, base.MASK):
                args = [80, 48, 0]
                args[index] = invalid
                yield case("invalid-slot", op, before, args)
    for offset, value in itertools.product((0, 32, 40, 48, 56, 64, 72),
                                            (0, 1, 2, 17, 33, 49, 65, 81, 113, 129, base.MASK)):
        modified = bytearray(before)
        base.put(modified, offset, value)
        for op in OPS:
            yield case("corrupt-chain/%d/%d" % (offset, value), op, bytes(modified), (80, 48, 0))
    for next_value, pprev_value in ((1, 0), (base.MASK, 0), (0, 1), (0, base.MASK), (49, 17)):
        modified = bytearray(before)
        base.put(modified, 80, next_value)
        base.put(modified, 88, pprev_value)
        for op in OPS:
            yield case("noncanonical-new", op, bytes(modified), (80, 48, 0))
    for op in OPS:
        before_zero = base.arena(128, heads=(16, 48), lists=((16, (0, 32, 64)),))
        yield case("neighbor-at-zero", op, before_zero, (80, 0, 16), alignment=3)
        before_new_zero = base.arena(128, heads=(16, 48), lists=((16, (32, 64)),))
        yield case("new-at-zero", op, before_new_zero, (0, 32, 16), alignment=5)
    nodes = tuple(range(32, 65520, 16))
    maximum = base.arena(65536, lists=((0, nodes),))
    for op in OPS:
        for neighbor in (nodes[0], 32768, nodes[-1]):
            yield case("maximum-chain", op, maximum, (65520, neighbor, 0), alignment=7)
    max_head = base.arena(65536, heads=(16, 65520), lists=((65520, (0, 32, 64)),))
    for op in OPS:
        yield case("maximum-head", op, max_head, (48, 32, 65520), alignment=7)
    corrupted = bytearray(maximum)
    base.put(corrupted, nodes[-1] + 8, base.MASK)
    cyclic = bytearray(maximum)
    base.put(cyclic, nodes[-1], nodes[0] + 1)
    for op in OPS:
        yield case("distant-tail-refusal", op, bytes(corrupted), (65520, nodes[0], 0), alignment=7)
        yield case("capacity-cycle-refusal", op, bytes(cyclic), (65520, nodes[0], 0), alignment=7)
