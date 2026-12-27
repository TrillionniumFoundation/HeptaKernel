#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent sequence contracts for native partition and relative insertion."""
from __future__ import annotations
import argparse
import itertools
import json
from pathlib import Path
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Queue partition checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import test_linux_queue_contracts_v1 as base
native = base.native
Arena, INVALID = base.Arena, base.INVALID
ring_image, hlist_image = base.ring_image, base.hlist_image
CUT = "native_linux_list_cut_position_v1"
ROTATE = "native_linux_list_rotate_to_front_v1"


def partition_contracts(loaded, checks):
    for head in range(6):
        for dest in range(6):
            if head == dest:
                continue
            nodes = tuple(n for n in range(6) if n not in (head, dest))
            for count in range(5):
                for entries in itertools.permutations(nodes, count):
                    before = ring_image(6, [(head, *entries), (dest,)])
                    align = (head + dest + count) % 8
                    for take in range(count + 1):
                        entry = head if take == 0 else entries[take - 1]
                        after = ring_image(6, [(head, *entries[take:]), (dest, *entries[:take])])
                        Arena(before, checks, align).call(loaded, CUT,
                            [16 * dest, 16 * head, 16 * entry], after=after,
                            label="partition/every-cut-position")
                    for position, entry in enumerate(entries):
                        changed = entries[position:] + entries[:position]
                        Arena(before, checks, align).call(loaded, ROTATE,
                            [16 * entry, 16 * head],
                            after=ring_image(6, [(head, *changed), (dest,)]),
                            label="partition/every-rotation-anchor")
    body = ring_image(8, [(0, 1, 2, 3), (4,), (5, 6)])
    for name, args in (
        (CUT, [0, 0, 32]), (CUT, [80, 0, 32]), (CUT, [64, 0, 96]),
        (CUT, [32, 0, 16]), (ROTATE, [0, 0]), (ROTATE, [96, 0]),
    ):
        Arena(body, checks).call(loaded, name, args, INVALID, label="partition/ownership-refusal")
    for name, args in ((CUT, [64, 0, 32]), (ROTATE, [32, 0])):
        for at in (0, 8, 16, 24, 32, 40, 48, 56):
            corrupt = bytearray(body)
            struct.pack_into("<Q", corrupt, at, (1 << 64) - 1)
            Arena(corrupt, checks).call(loaded, name, args, INVALID,
                                      label="partition/complete-source-refusal")
        for index in range(len(args)):
            for bad in (1, 8, 128, 1 << 32, (1 << 64) - 16, (1 << 64) - 1):
                changed = list(args); changed[index] = bad
                Arena(body, checks).call(loaded, name, changed, INVALID,
                                        label="partition/offset-refusal")
        for length in (0, 1, 15, 17, 65537, (1 << 64) - 1):
            Arena(body, checks).call(loaded, name, args, INVALID,
                                    label="partition/length-refusal", length=length)
    # Unrelated malformed rings must remain byte-identical, without blocking this cut.
    corrupt = bytearray(body); struct.pack_into("<Q", corrupt, 80, (1 << 64) - 1)
    after = bytearray(ring_image(8, [(0, 3), (4, 1, 2), (5, 6)]))
    struct.pack_into("<Q", after, 80, (1 << 64) - 1)
    Arena(corrupt, checks).call(loaded, CUT, [64, 0, 32], after=after,
                              label="partition/unrelated-state-preservation")
    entries = tuple(range(1, 4095))
    arena = Arena(ring_image(4096, [(0, *entries), (4095,)]), checks, 7)
    prefix, suffix = entries[:2048], entries[2048:]
    arena.call(loaded, CUT, [65520, 0, 32768],
        after=ring_image(4096, [(0, *suffix), (4095, *prefix)]),
        label="partition/maximum-arena-cut")
    arena.call(loaded, ROTATE, [32768, 65520],
        after=ring_image(4096, [(0, *suffix), (4095, *prefix[-1:], *prefix[:-1])]),
        label="partition/retained-destination-rotation")
    arena.call(loaded, CUT, [65520, 0, 0], INVALID,
               label="partition/retained-nonempty-destination-refusal")
    corrupt = bytearray(ring_image(4096, [(0, *entries), (4095,)]))
    struct.pack_into("<Q", corrupt, 16 * 4094 + 8, 0)
    for name, args in ((CUT, [65520, 0, 16]), (ROTATE, [16, 0])):
        Arena(corrupt, checks).call(loaded, name, args, INVALID,
                                  label="partition/distant-preflight-refusal")


def insertion_contracts(loaded, checks):
    names = {side: "native_linux_hlist_add_" + side + "_v1" for side in ("before", "behind")}
    for head in (0, 1):
        other = 1 - head
        for count in range(1, 5):
            for entries in itertools.permutations(range(2, 6), count):
                before = hlist_image(8, {head: list(entries), other: []})
                for index, neighbor in enumerate(entries):
                    for side, name in names.items():
                        sequence = list(entries)
                        sequence.insert(index + (side == "behind"), 6)
                        arena = Arena(before, checks, (head + count + index) % 8)
                        arena.call(loaded, name, [96, 16 * neighbor, 16 * head],
                            after=hlist_image(8, {head: sequence, other: []}),
                            label="insertion/every-relative-position")
                        # A newly inserted native node becomes the next insertion anchor.
                        next_side = "behind" if side == "before" else "before"
                        sequence.insert(sequence.index(6) + (next_side == "behind"), 7)
                        arena.call(loaded, names[next_side], [112, 96, 16 * head],
                            after=hlist_image(8, {head: sequence, other: []}),
                            label="insertion/retained-new-anchor")
                        arena.call(loaded, name, [96, 16 * neighbor, 16 * head], INVALID,
                            label="insertion/retained-linked-new-refusal")
    body = hlist_image(8, {0: [2, 3, 4], 1: [5]})
    for name in names.values():
        for args in ([96, 80, 0], [96, 32, 16], [32, 32, 0],
                     [0, 32, 0], [96, 0, 0], [32, 48, 0]):
            Arena(body, checks).call(loaded, name, args, INVALID,
                                    label="insertion/ownership-refusal")
        for at in (0, 32, 40, 48, 56, 64, 72):
            corrupt = bytearray(body)
            struct.pack_into("<Q", corrupt, at, (1 << 64) - 1)
            Arena(corrupt, checks).call(loaded, name, [96, 32, 0], INVALID,
                                      label="insertion/distant-corruption-refusal")
        for index in range(3):
            for bad in (1, 8, 128, 1 << 32, (1 << 64) - 16, (1 << 64) - 1):
                args = [96, 48, 0]; args[index] = bad
                Arena(body, checks).call(loaded, name, args, INVALID,
                                        label="insertion/offset-refusal")
        for length in (0, 1, 15, 17, 65537, (1 << 64) - 1):
            Arena(body, checks).call(loaded, name, [96, 48, 0], INVALID,
                                    label="insertion/length-refusal", length=length)
        corrupt = bytearray(body); struct.pack_into("<Q", corrupt, 16, (1 << 64) - 1)
        sequence = [2, 6, 3, 4] if name == names["before"] else [2, 3, 6, 4]
        after = bytearray(hlist_image(8, {0: sequence, 1: [5]}))
        struct.pack_into("<Q", after, 16, (1 << 64) - 1)
        Arena(corrupt, checks).call(loaded, name, [96, 48, 0], after=after,
                                  label="insertion/unrelated-state-preservation")
    entries = list(range(1, 4095))
    before = hlist_image(4096, {0: entries})
    for side, name in names.items():
        sequence = list(entries)
        sequence.insert(len(entries) - (side == "before"), 4095)
        Arena(before, checks, 7).call(loaded, name, [65520, 65504, 0],
            after=hlist_image(4096, {0: sequence}), label="insertion/full-capacity")
    before = hlist_image(4096, {4095: [0], 4094: []})
    for side, name in names.items():
        sequence = [1, 0] if side == "before" else [0, 1]
        Arena(before, checks, 1).call(loaded, name, [16, 0, 65520],
            after=hlist_image(4096, {4095: sequence, 4094: []}),
            label="insertion/zero-node-maximum-head")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--partition-build-report", type=Path)
    parser.add_argument("--hlist-insert-build-report", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not (args.partition_build_report or args.hlist_insert_build_report):
        parser.error("At least one native build report is required")
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    checks = base.Checks()
    report = dict(schema="heptakernel.linux-queue-partition-contracts.v1", status="FAIL",
        source=native.identity(__file__), helper=native.identity(base.__file__),
        build_reports={}, loaded_libraries=0, new_subject_compiles=0, new_guest_executions=0,
        full_linux_acceptance="HOLD", default_runtime_integrated=False,
        evidence_kind="fresh native assertions with independent sequence serialization")
    loaded = {}
    try:
        for family, path in (("partition", args.partition_build_report),
                             ("hlist_insert", args.hlist_insert_build_report)):
            if path:
                report["build_reports"][family] = native.identity(path)
                loaded[family] = native.Loaded(json.loads(path.read_bytes()))
                report["loaded_libraries"] += 1
        if "partition" in loaded:
            partition_contracts(loaded["partition"], checks)
        if "hlist_insert" in loaded:
            insertion_contracts(loaded["hlist_insert"], checks)
        for provider in loaded.values():
            provider.check()
        for row in list(report["build_reports"].values()) + [report["source"], report["helper"]]:
            assert native.identity(row["path"]) == row
        report["status"] = "PASS"
    except BaseException as error:
        report["error"] = repr(error); raise
    finally:
        report["calls_by_contract"] = dict(sorted(checks.counts.items()))
        report["native_calls"], report["native_returns"] = checks.attempted, checks.returned
        report["passed_native_calls"] = sum(checks.counts.values())
        report["passed_observation_digest"] = checks.digest.hexdigest()
        native.save(output / "report.json", report)
        print(json.dumps(report, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
