#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent sequence model and deterministic histories for checked hlist.

Valid lists are decoded to Python node sequences, changed as sequences, then
serialized. This is not an interpreter for the HIA implementation.
"""
from __future__ import annotations
import itertools
import random

MASK = (1 << 64) - 1
INVALID = (1 << 64) - 22
OPS = {"init_head": 1, "init_node": 1, "add_head": 2, "del_init": 2,
       "move_list": 2, "empty": 1, "unhashed": 1}
EXPORTS = {op: "native_linux_hlist_" + op + "_v1" for op in OPS}

def word(data, offset):
    return int.from_bytes(data[offset:offset + 8], "little")

def put(data, offset, value):
    data[offset:offset + 8] = value.to_bytes(8, "little")

def valid(length, offset):
    return 16 <= length <= 65536 and length % 16 == 0 and 0 <= offset <= length - 16 and offset % 16 == 0

def sequence(data, length, head):
    if not valid(length, head):
        raise ValueError("head")
    result, seen, previous, token = [], {head}, head + 1, word(data, head)
    while token:
        node = token - 1
        if not valid(length, node) or node in seen or word(data, node + 8) != previous:
            raise ValueError("chain")
        result.append(node)
        seen.add(node)
        previous, token = node + 1, word(data, node)
    return result

def serialize(data, head, nodes):
    put(data, head, nodes[0] + 1 if nodes else 0)
    for i, node in enumerate(nodes):
        put(data, node, nodes[i + 1] + 1 if i + 1 < len(nodes) else 0)
        put(data, node + 8, (nodes[i - 1] if i else head) + 1)

def reference(op, before, length, args):
    data = bytearray(before)
    if any(not valid(length, a) for a in args):
        return INVALID, bytes(data)
    if len(args) == 2 and args[0] == args[1]:
        return INVALID, bytes(data)
    if op == "init_head":
        put(data, args[0], 0)
    elif op == "init_node":
        data[args[0]:args[0] + 16] = bytes(16)
    elif op == "empty":
        return int(word(data, args[0]) == 0), bytes(data)
    elif op == "unhashed":
        return int(word(data, args[0] + 8) == 0), bytes(data)
    elif op in ("add_head", "del_init"):
        node, head = args
        try:
            nodes = sequence(data, length, head)
        except ValueError:
            return INVALID, bytes(data)
        detached = data[node:node + 16] == bytes(16)
        if op == "add_head":
            if not detached or node in nodes:
                return INVALID, bytes(data)
            serialize(data, head, [node] + nodes)
        elif detached:
            if node in nodes:
                return INVALID, bytes(data)
        elif node not in nodes:
            return INVALID, bytes(data)
        else:
            serialize(data, head, [n for n in nodes if n != node])
            data[node:node + 16] = bytes(16)
    elif op == "move_list":
        old, new = args
        try:
            nodes = sequence(data, length, old)
        except ValueError:
            return INVALID, bytes(data)
        if word(data, new) != 0 or new in nodes:
            return INVALID, bytes(data)
        serialize(data, old, [])
        serialize(data, new, nodes)
    else:
        raise ValueError(op)
    return 0, bytes(data)

def arena(size=128, heads=(0, 16), lists=()):
    data = bytearray((index * 73 + 19) % 256 for index in range(size))
    heads = tuple(heads)
    for slot in range(0, size, 16):
        if slot in heads:
            put(data, slot, 0)
        else:
            data[slot:slot + 16] = bytes(16)
    for head, nodes in lists:
        serialize(data, head, list(nodes))
    return bytes(data)

def case(group, op, before, args, length=None, alignment=0):
    if length is None:
        length = len(before)
    result, after = reference(op, before, length, tuple(args))
    return dict(group=group, op=op, arena=before.hex(), after=after.hex(), length=length,
                args=list(args), result=result, alignment=alignment)

def histories():
    for alignment in range(8):
        for seed in range(8):
            group = "history/%d/%d" % (alignment, seed)
            rng = random.Random(0x484C495354 + seed)
            heads = (0, 16)
            nodes = tuple(range(32, 192, 16))
            data = bytes((index * 29 + seed) % 256 for index in range(192))
            setup = [("init_head", (h,)) for h in heads] + [("init_node", (n,)) for n in nodes]
            operations = list(setup)
            for step in range(100):
                op = ("add_head", "del_init", "empty", "unhashed", "move_list")[rng.randrange(5)]
                if op in ("add_head", "del_init"):
                    args = (rng.choice(nodes), rng.choice(heads))
                elif op == "move_list":
                    args = heads if rng.randrange(2) else heads[::-1]
                elif op == "empty":
                    args = (rng.choice(heads),)
                else:
                    args = (rng.choice(nodes),)
                operations.append((op, args))
            for op, args in operations:
                item = case(group, op, data, args, alignment=alignment)
                yield item
                data = bytes.fromhex(item["after"])

def cases():
    yield from histories()
    # Every relative slot including offset zero; head padding is nonzero.
    for size in (16, 32, 48, 256):
        data = arena(size, heads=tuple(range(0, size, 16)))
        for offset in range(0, size, 16):
            for op in ("init_head", "init_node", "empty", "unhashed"):
                for alignment in range(8):
                    yield case("slots/%d" % size, op, data, (offset,), alignment=alignment)
    data = arena(96, heads=(16, 48), lists=((16, (0, 32)),))
    for op, args in (("del_init", (0, 16)), ("add_head", (64, 16)), ("move_list", (16, 48)),
                     ("empty", (16,)), ("unhashed", (0,))):
        yield case("offset-zero-node", op, data, args)
    base = arena(128, lists=((0, (32, 48, 64)),))
    for op, count in OPS.items():
        good = (80, 0) if op in ("add_head", "del_init") else (0, 16) if op == "move_list" else (0,)
        for length in (0, 1, 15, 17, 65535, 65537, 65552, MASK):
            yield case("invalid-view", op, base, good, length=length)
        for index in range(count):
            for bad in (1, 8, 15, 127, 128, 1 << 63, MASK):
                args = list(good)
                args[index] = bad
                yield case("invalid-slot", op, base, args)
        if count == 2:
            yield case("same-slot", op, base, (0, 0))
    operations = (("add_head", (80, 0)), ("del_init", (48, 0)),
                  ("move_list", (0, 16)), ("empty", (0,)), ("unhashed", (48,)))
    for offset, value in itertools.product((0, 32, 40, 48, 56, 64, 72),
                                            (0, 1, 2, 17, 33, 49, 65, 81, 113, 129, MASK)):
        changed = bytearray(base)
        put(changed, offset, value)
        for op, args in operations:
            yield case("corrupt-link/%d/%d" % (offset, value), op, bytes(changed), args)
    yield case("destination-is-tail", "move_list", base, (0, 64))
    yield case("wrong-owner", "del_init", base, (48, 16))
    changed = bytearray(base)
    put(changed, 80, 0xABCDEF0123456789)
    yield case("unhashed-reads-only-pprev", "unhashed", bytes(changed), (80,))
    yield case("noncanonical-detached-refusal", "add_head", bytes(changed), (80, 0))
    yield case("noncanonical-detached-refusal", "del_init", bytes(changed), (80, 0))
    # Last legal slot and complete long-chain preflight at the maximum arena.
    nodes = tuple(range(32, 65520, 16))
    maximum = arena(65536, lists=((0, nodes),))
    for op, args in (("add_head", (65520, 0)), ("del_init", (32768, 0)),
                     ("move_list", (0, 16)), ("move_list", (0, 65520)), ("init_node", (65520,))):
        yield case("maximum-arena", op, maximum, args, alignment=7)
    corrupt = bytearray(maximum)
    put(corrupt, nodes[-1] + 8, MASK)
    for op, args in (("add_head", (65520, 0)), ("del_init", (32, 0)), ("move_list", (0, 16))):
        yield case("late-corruption-no-writes", op, bytes(corrupt), args, alignment=7)

    cycle = bytearray(maximum)
    put(cycle, nodes[-1], nodes[0] + 1)
    for op, args in (("add_head", (65520, 0)), ("del_init", (32, 0)), ("move_list", (0, 16))):
        yield case("capacity-chain-cycle", op, bytes(cycle), args, alignment=7)

def expected_record(index, item):
    alignment = item["alignment"]
    prefix = bytes((i * 17 + 0xA3) % 256 for i in range(32 + alignment))
    suffix = bytes((i * 31 + 0x71) % 256 for i in range(32))
    return dict(index=index, group=item["group"], op=item["op"], args=item["args"],
                length=item["length"], alignment=alignment, result=item["result"],
                before=(prefix + bytes.fromhex(item["arena"]) + suffix).hex(),
                after=(prefix + bytes.fromhex(item["after"]) + suffix).hex())
