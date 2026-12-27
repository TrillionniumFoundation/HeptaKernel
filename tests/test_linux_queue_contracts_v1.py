#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent native queue topology and paired lifecycle contracts.

Expected states are serialized from sequences, with no author-model imports.
Every call checks the complete live allocation, including both guards and
unrelated nodes. This test uses existing build reports and compiles no subject.
"""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Queue contract checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import hia_primitives_native as native
INVALID = (1 << 64) - 22
PADDING = int.from_bytes(b"m" * 8, "little")


def ring_image(slots, cycles):
    links = [(n, n) for n in range(slots)]
    used = set()
    for cycle in cycles:
        assert cycle and len(set(cycle)) == len(cycle)
        assert not used.intersection(cycle)
        assert all(0 <= n < slots for n in cycle)
        used.update(cycle)
        for i, node in enumerate(cycle):
            links[node] = (cycle[(i + 1) % len(cycle)], cycle[i - 1])
    return b"".join(struct.pack("<QQ", 16 * nxt, 16 * prv) for nxt, prv in links)


def hlist_image(slots, heads):
    words = [(0, 0)] * slots
    occupied = set(heads)
    for head, entries in heads.items():
        assert 0 <= head < slots and len(set(entries)) == len(entries)
        assert not occupied.intersection(entries)
        assert all(0 <= n < slots for n in entries)
        occupied.update(entries)
        words[head] = (16 * entries[0] + 1 if entries else 0, PADDING)
        for i, node in enumerate(entries):
            nxt = 16 * entries[i + 1] + 1 if i + 1 < len(entries) else 0
            previous = head if i == 0 else entries[i - 1]
            words[node] = (nxt, 16 * previous + 1)
    return b"".join(struct.pack("<QQ", *pair) for pair in words)


class Checks:
    def __init__(self):
        self.counts = Counter()
        self.attempted = 0
        self.returned = 0
        self.digest = hashlib.sha256()

    def observe(self, label, name, args, result, before, after):
        self.counts[label] += 1
        self.digest.update(json.dumps([
            label, name, args, result, hashlib.sha256(before).hexdigest(),
            hashlib.sha256(after).hexdigest()], separators=(",", ":")).encode())


class Arena:
    def __init__(self, body, checks, alignment=0):
        assert 0 <= alignment < 8
        self.prefix, self.suffix = b"\xa5" * (32 + alignment), b"\x5a" * 32
        self.body, self.checks = bytes(body), checks
        raw = self.prefix + self.body + self.suffix
        self.memory = C.create_string_buffer(raw, len(raw))
        self.address = C.addressof(self.memory) + len(self.prefix)
        assert self.address % 8 == alignment

    def call(self, loaded, name, args, expected=0, after=None, label="call", length=None):
        before = self.prefix + self.body + self.suffix
        assert self.memory.raw == before, ("pre-call state changed", label, name)
        self.checks.attempted += 1
        result = loaded[name](self.address, len(self.body) if length is None else length, *args)
        self.checks.returned += 1
        next_body = self.body if after is None else bytes(after)
        wanted, actual = self.prefix + next_body + self.suffix, self.memory.raw
        assert result == expected, ("result", label, name, args, result, expected)
        assert actual == wanted, ("complete allocation", label, name, args,
            hashlib.sha256(actual).hexdigest(), hashlib.sha256(wanted).hexdigest())
        self.checks.observe(label, name, args, result, before, actual)
        self.body = next_body
        return result


def list_contracts(loaded, checks):
    rotate, replace = "native_linux_list_rotate_left_v1", "native_linux_list_replace_init_v1"
    for head in range(6):
        other = tuple(n for n in range(6) if n != head)
        for count in range(5):
            for entries in itertools.permutations(other, count):
                cycle = (head,) + entries
                before = ring_image(6, [cycle])
                align = (head + count) % 8
                changed = (head,) + entries[1:] + entries[:1]
                Arena(before, checks, align).call(loaded, rotate, [16 * head],
                    after=ring_image(6, [changed]), label="list/exhaustive-rotation")
                spare = sorted(set(range(6)) - set(cycle))
                if spare:
                    for old in cycle:
                        changed = tuple(spare[0] if n == old else n for n in cycle)
                        after = before if len(cycle) == 1 else ring_image(6, [changed])
                        Arena(before, checks, align).call(loaded, replace, [16 * old, 16 * spare[0]],
                            after=after, label="list/exhaustive-replacement")
                if len(spare) > 1:
                    Arena(before, checks, align).call(loaded, replace, [16 * spare[0], 16 * spare[1]],
                        label="list/detached-replacement")
    body = ring_image(6, [(0, 1, 2, 3)])
    for name, args in ((rotate, [0]), (replace, [32, 64])):
        for length in (0, 1, 15, 17, 65537, (1 << 64) - 1):
            Arena(body, checks).call(loaded, name, args, INVALID,
                label="list/length-refusal", length=length)
        for index in range(len(args)):
            for bad in (1, 8, 96, 1 << 32, (1 << 64) - 16, (1 << 64) - 1):
                invalid = list(args); invalid[index] = bad
                Arena(body, checks).call(loaded, name, invalid, INVALID, label="list/offset-refusal")
    for name, args, words in ((replace, [32, 64], (32, 40, 56, 16, 64, 72)),
                              (rotate, [0], (0, 8, 16, 24, 40, 48))):
        for at in words:
            corrupt = bytearray(body)
            struct.pack_into("<Q", corrupt, at, (1 << 64) - 1)
            Arena(corrupt, checks).call(loaded, name, args, INVALID, label="list/reciprocal-refusal")
    for old in range(6):
        Arena(body, checks).call(loaded, replace, [16 * old, 16 * old], INVALID,
                                label="list/self-alias-refusal")
    body = ring_image(4096, [(4095, 0, 1, 2)])
    Arena(body, checks, 7).call(loaded, rotate, [65520],
        after=ring_image(4096, [(4095, 1, 2, 0)]), label="list/maximum-arena")
    Arena(body, checks, 1).call(loaded, replace, [0, 65504],
        after=ring_image(4096, [(4095, 4094, 1, 2)]), label="list/maximum-arena")


def hname(op):
    return "native_linux_hlist_" + op + "_v1"


def initialized_hlist(loaded, checks, slots=8, alignment=0):
    arena = Arena(b"m" * (16 * slots), checks, alignment)
    for head in (0, 1):
        after = bytearray(arena.body); struct.pack_into("<Q", after, 16 * head, 0)
        arena.call(loaded, hname("init_head"), [16 * head], after=after,
                   label="hlist/native-initialization")
    for node in range(2, slots):
        after = bytearray(arena.body); after[16 * node:16 * node + 16] = bytes(16)
        arena.call(loaded, hname("init_node"), [16 * node], after=after,
                   label="hlist/native-initialization")
    assert arena.body == hlist_image(slots, {0: [], 1: []})
    return arena


def hlist_contracts(loaded, checks):
    for alignment in range(8):
        for order in itertools.permutations(range(2, 6)):
            heads = {0: [], 1: []}
            arena = initialized_hlist(loaded, checks, 8, alignment)
            for node in order:
                heads[0].insert(0, node)
                arena.call(loaded, hname("add_head"), [16 * node, 0],
                    after=hlist_image(8, heads), label="hlist/retained-add")
                arena.call(loaded, hname("unhashed"), [16 * node], expected=0,
                    label="hlist/retained-query")
            heads[1], heads[0] = heads[0], []
            arena.call(loaded, hname("move_list"), [0, 16],
                after=hlist_image(8, heads), label="hlist/retained-move")
            node = heads[1].pop(1)
            arena.call(loaded, hname("del_init"), [16 * node, 16],
                after=hlist_image(8, heads), label="hlist/retained-delete")
            arena.call(loaded, hname("del_init"), [16 * node, 16], label="hlist/detached-repeat")
            heads[0].insert(0, node)
            arena.call(loaded, hname("add_head"), [16 * node, 0],
                after=hlist_image(8, heads), label="hlist/retained-reuse")
            arena.call(loaded, hname("move_list"), [16, 0], INVALID,
                       label="hlist/nonempty-head-refusal")
            arena.call(loaded, hname("move_list"), [16, 16 * heads[1][-1]], INVALID,
                       label="hlist/tail-head-alias-refusal")
            for node in list(heads[1]):
                heads[1].remove(node)
                arena.call(loaded, hname("del_init"), [16 * node, 16],
                    after=hlist_image(8, heads), label="hlist/retained-drain")
            node = heads[0].pop()
            arena.call(loaded, hname("del_init"), [16 * node, 0],
                after=hlist_image(8, heads), label="hlist/retained-drain")
            for head in heads:
                arena.call(loaded, hname("empty"), [16 * head], expected=1,
                           label="hlist/retained-query")
            for node in range(2, 8):
                arena.call(loaded, hname("unhashed"), [16 * node], expected=1,
                           label="hlist/retained-query")
            arena.call(loaded, hname("move_list"), [0, 16], label="hlist/empty-move")
    body = hlist_image(8, {0: [2, 3, 4, 5], 1: []})
    for at in (0, 40, 48, 56, 72, 80, 88):
        corrupt = bytearray(body); struct.pack_into("<Q", corrupt, at, (1 << 64) - 1)
        for op, args in (("add_head", [96, 0]), ("del_init", [48, 0]), ("move_list", [0, 16])):
            Arena(corrupt, checks).call(loaded, hname(op), args, INVALID,
                                      label="hlist/distant-corruption-refusal")
    for op, args in (("init_head", [0]), ("init_node", [96]), ("add_head", [96, 0]),
                     ("del_init", [48, 0]), ("move_list", [0, 16]),
                     ("empty", [0]), ("unhashed", [96])):
        for index in range(len(args)):
            for bad in (1, 8, 128, 1 << 32, (1 << 64) - 16, (1 << 64) - 1):
                invalid = list(args); invalid[index] = bad
                Arena(body, checks).call(loaded, hname(op), invalid, INVALID, label="hlist/offset-refusal")
        for length in (0, 1, 15, 17, 65537, (1 << 64) - 1):
            Arena(body, checks).call(loaded, hname(op), args, INVALID,
                                    label="hlist/length-refusal", length=length)
    heads = {0: list(range(1, 4096))}
    arena = Arena(hlist_image(4096, heads), checks, 7)
    heads[0].remove(4095)
    arena.call(loaded, hname("del_init"), [65520, 0],
        after=hlist_image(4096, heads), label="hlist/full-capacity-traversal")
    heads[0].insert(0, 4095)
    arena.call(loaded, hname("add_head"), [65520, 0],
        after=hlist_image(4096, heads), label="hlist/full-capacity-traversal")
    corrupt = bytearray(arena.body)
    struct.pack_into("<Q", corrupt, 16 * heads[0][-1], 16 * heads[0][0] + 1)
    Arena(corrupt, checks).call(loaded, hname("del_init"), [32, 0], INVALID,
                               label="hlist/full-capacity-cycle-refusal")
    heads = {4095: [0], 4094: []}
    arena = Arena(hlist_image(4096, heads), checks, 1)
    heads[4094], heads[4095] = heads[4095], []
    arena.call(loaded, hname("move_list"), [65520, 65504],
        after=hlist_image(4096, heads), label="hlist/zero-node-maximum-head")
    heads[4094].remove(0)
    arena.call(loaded, hname("del_init"), [0, 65504],
        after=hlist_image(4096, heads), label="hlist/zero-node-maximum-head")


def paired_lifecycle(list_loaded, hlist_loaded, checks):
    queue, index = [2, 3, 4, 5], {0: [], 1: []}
    ready = Arena(ring_image(8, [(0, *queue)]), checks, 3)
    registry = initialized_hlist(hlist_loaded, checks, 8, 5)
    for node in reversed(queue):
        index[0].insert(0, node)
        registry.call(hlist_loaded, hname("add_head"), [16 * node, 0],
            after=hlist_image(8, index), label="paired/registration")
    for step in range(64):
        queue = queue[1:] + queue[:1]
        ready.call(list_loaded, "native_linux_list_rotate_left_v1", [0],
            after=ring_image(8, [(0, *queue)]), label="paired/rotation")
        old = queue[step % len(queue)]
        new = min(set(range(2, 8)) - set(queue))
        queue[queue.index(old)] = new
        ready.call(list_loaded, "native_linux_list_replace_init_v1", [16 * old, 16 * new],
            after=ring_image(8, [(0, *queue)]), label="paired/replacement")
        index[0].remove(old)
        registry.call(hlist_loaded, hname("del_init"), [16 * old, 0],
            after=hlist_image(8, index), label="paired/retirement")
        index[0].insert(0, new)
        registry.call(hlist_loaded, hname("add_head"), [16 * new, 0],
            after=hlist_image(8, index), label="paired/re-registration")
        assert set(queue) == set(index[0])
    assert not index[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list-build-report", type=Path)
    parser.add_argument("--hlist-build-report", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if not (args.list_build_report or args.hlist_build_report):
        parser.error("At least one native build report is required")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    checks = Checks()
    report = dict(schema="heptakernel.linux-queue-contracts.v1", status="FAIL",
        source=native.identity(__file__), build_reports={}, loaded_libraries=0,
        new_subject_compiles=0, new_guest_executions=0,
        evidence_kind="fresh native assertions with independent sequence serialization",
        full_linux_acceptance="HOLD", default_runtime_integrated=False)
    loaded = {}
    try:
        for family, path in (("list", args.list_build_report), ("hlist", args.hlist_build_report)):
            if path:
                report["build_reports"][family] = native.identity(path)
                loaded[family] = native.Loaded(json.loads(path.read_bytes()))
                report["loaded_libraries"] += 1
        if "list" in loaded:
            list_contracts(loaded["list"], checks)
        if "hlist" in loaded:
            hlist_contracts(loaded["hlist"], checks)
        if len(loaded) == 2:
            paired_lifecycle(loaded["list"], loaded["hlist"], checks)
        for provider in loaded.values():
            provider.check()
        for row in report["build_reports"].values():
            assert native.identity(row["path"]) == row
        report["status"] = "PASS"
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        report["calls_by_contract"] = dict(sorted(checks.counts.items()))
        report["native_calls"] = checks.attempted
        report["native_returns"] = checks.returned
        report["passed_native_calls"] = sum(checks.counts.values())
        report["passed_observation_digest"] = checks.digest.hexdigest()
        native.save(output / "report.json", report)
        print(json.dumps(report, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
