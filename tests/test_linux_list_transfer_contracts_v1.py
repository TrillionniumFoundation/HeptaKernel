#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent joint native contracts for list cut-before and bulk-move-tail."""
from __future__ import annotations
import argparse
from collections import Counter
import ctypes as C
import gzip
import itertools
import json
from pathlib import Path
import random
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("List transfer contracts require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import hia_primitives_native as native

SCHEMA = "heptakernel.linux-list-transfer-contracts.v1"
INVALID = (1 << 64) - 22
EXPORTS = {"cut": "native_linux_list_cut_before_v1",
           "bulk": "native_linux_list_bulk_move_tail_v1"}


def image(slots, rings, seed):
    """Build circular directed edges over unrelated noise; offsets are byte addresses."""
    raw = bytearray(random.Random(seed).randbytes(slots * 16))
    occupied = set()
    for head, members in rings.items():
        cycle = [head, *members]
        assert len(set(cycle)) == len(cycle) and not occupied.intersection(cycle)
        assert all(type(offset) is int and offset % 16 == 0 and 0 <= offset < len(raw)
                   for offset in cycle)
        occupied.update(cycle)
        for left, right in zip(cycle, cycle[1:] + cycle[:1]):
            struct.pack_into("<Q", raw, left, right)
            struct.pack_into("<Q", raw, right + 8, left)
    return bytes(raw)


def decode(raw, head):
    """Independently traverse actual forward/backward rings with reciprocal checks."""
    def fields(at):
        assert type(at) is int and at % 16 == 0 and 0 <= at <= len(raw) - 16
        return struct.unpack_from("<QQ", raw, at)
    forward, seen, current = [], {head}, fields(head)[0]
    while current != head:
        assert current not in seen and len(seen) < len(raw) // 16
        seen.add(current)
        forward.append(current)
        nxt, previous = fields(current)
        assert fields(previous)[0] == current and fields(nxt)[1] == current
        current = nxt
    backward, seen, current = [], {head}, fields(head)[1]
    while current != head:
        assert current not in seen and len(seen) < len(raw) // 16
        seen.add(current)
        backward.append(current)
        current = fields(current)[1]
    assert backward == forward[::-1]
    assert fields(fields(head)[0])[1] == head and fields(fields(head)[1])[0] == head
    return forward


def transformed(rings, family, args):
    changed = {head: list(members) for head, members in rings.items()}
    if family == "cut":
        dest, source, boundary = args
        sequence = rings[source]
        end = len(sequence) if boundary == source else sequence.index(boundary)
        assert dest != source and not rings[dest]
        changed[dest], changed[source] = sequence[:end], sequence[end:]
    else:
        head, first, last = args
        sequence = rings[head]
        start, end = sequence.index(first), sequence.index(last)
        assert start <= end
        changed[head] = sequence[:start] + sequence[end + 1:] + sequence[start:end + 1]
    return changed


def row(family, label, args, before, after=None, *, rings=None, result=0,
        align=0, length=None, session=None):
    return dict(family=family, label=label, args=list(args), before=before,
                after=before if after is None else after, result=result,
                alignment=align, length=len(before) if length is None else length,
                session=session, rings={} if rings is None else rings)


def cases(families):
    # Exhaustive independent offset relabelings, including gaps and offset zero.
    offsets = [16 * slot for slot in (0, 1, 3, 6, 8, 11)]
    if "cut" in families:
        for index, placement in enumerate(itertools.permutations(offsets, 5)):
            source, dest, *members = placement
            rings = {source: members, dest: []}
            before = image(13, rings, index + 177)
            for count in range(4):
                entry = source if count == 3 else members[count]
                args = [dest, source, entry]
                after_rings = transformed(rings, "cut", args)
                yield row("cut", "relabel/every-prefix", args, before,
                          image(13, after_rings, index + 177), rings=after_rings,
                          align=(index + count) % 8)
    if "bulk" in families:
        for index, placement in enumerate(itertools.permutations(offsets, 4)):
            head, *members = placement
            rings = {head: members}
            before = image(13, rings, index + 711)
            for first in range(3):
                for last in range(3):
                    args = [head, members[first], members[last]]
                    if first > last:
                        yield row("bulk", "relabel/reversed-interval", args, before,
                                  rings=rings, result=INVALID, align=(index + first) % 8)
                    else:
                        after_rings = transformed(rings, "bulk", args)
                        after = image(13, after_rings, index + 711)
                        session = f"idempotence/{index}/{first}/{last}"
                        yield row("bulk", "relabel/every-interval", args, before, after,
                                  rings=after_rings, align=(index + first) % 8, session=session)
                        yield row("bulk", "metamorphic/tail-idempotence", args, after,
                                  rings=after_rings, align=(index + first) % 8, session=session)

    # Retained allocations compose both providers across randomly relabeled heads.
    for alignment in range(8):
        for seed, size in enumerate((16, 32, 96, 256)):
            rng = random.Random(0x71A450 + seed)
            slots = list(range(size))
            rng.shuffle(slots)
            heads = [16 * value for value in slots[:4]]
            rings = {head: [] for head in heads}
            rings[heads[0]] = [16 * value for value in slots[4:-2]]
            noise_seed = 3001 + seed
            session = f"mixed-history/{alignment}/{seed}"
            for step in range(96):
                before = image(size, rings, noise_seed)
                family = "cut" if "cut" in families and ("bulk" not in families or step % 3 == 0) else "bulk"
                result = 0
                if family == "cut":
                    empty = [head for head in heads if not rings[head]]
                    if empty:
                        dest = rng.choice(empty)
                        source = rng.choice([head for head in heads if head != dest])
                        members = rings[source]
                        count = rng.randrange(len(members) + 1)
                        args = [dest, source, source if count == len(members) else members[count]]
                        rings = transformed(rings, family, args)
                    else:
                        dest, source = rng.sample(heads, 2)
                        args, result = [dest, source, source], INVALID
                else:
                    head = rng.choice([head for head in heads if rings[head]])
                    members = rings[head]
                    indices = sorted([rng.randrange(len(members)), rng.randrange(len(members))])
                    if step % 11 == 0 and indices[0] < indices[1]:
                        indices.reverse()
                        result = INVALID
                    args = [head, members[indices[0]], members[indices[1]]]
                    if result == 0:
                        rings = transformed(rings, family, args)
                yield row(family, "history/composed-transfers", args, before,
                          image(size, rings, noise_seed), rings=rings, result=result,
                          align=alignment, session=session)

    source, dest = 80, 400
    rings = {source: [0, 448, 208, 64, 352, 32], dest: [], 192: [160, 320]}
    original = image(32, rings, 8409)
    for family in families:
        args = [dest, source, 208] if family == "cut" else [source, 0, 448]
        for node in [source, *rings[source]]:
            for field in (0, 8):
                for bad in (1, 512, 1 << 63, 192):
                    damaged = bytearray(original)
                    struct.pack_into("<Q", damaged, node + field, bad)
                    yield row(family, "refusal/complete-ring-corruption", args, bytes(damaged),
                              result=INVALID)
        for index in range(3):
            for bad in (1, 8, 512, 1 << 32, (1 << 64) - 16, (1 << 64) - 1):
                altered = args.copy()
                altered[index] = bad
                yield row(family, "refusal/scalar-geometry", altered, original,
                          rings=rings, result=INVALID)
        for length in (0, 1, 15, 17, 65537, (1 << 64) - 1):
            yield row(family, "refusal/view-geometry", args, original,
                      rings=rings, result=INVALID, length=length)
        foreign = ([dest, source, 320], [source, source, 0], [192, source, 0]) if family == "cut" else (
                   [source, 0, 320], [source, source, 448], [source, 0, source], [source, 208, 0])
        for wrong in foreign:
            yield row(family, "refusal/ownership-and-order", wrong, original,
                      rings=rings, result=INVALID)
        # A malformed unrelated list is outside this operation's ownership.
        damaged = bytearray(original)
        struct.pack_into("<Q", damaged, 192, (1 << 64) - 1)
        after_rings = transformed(rings, family, args)
        after = bytearray(image(32, after_rings, 8409))
        struct.pack_into("<Q", after, 192, (1 << 64) - 1)
        checked = {head: members for head, members in after_rings.items() if head != 192}
        yield row(family, "ownership/unrelated-malformed-ring", args, bytes(damaged),
                  bytes(after), rings=checked, align=7)

    # Upper offset and arena boundaries, with genuine retained round trips.
    members = [16 * slot for slot in range(1, 4095)]
    large = {0: members, 65520: []}
    before = image(4096, large, 4801)
    if "cut" in families:
        args = [65520, 0, 0]
        moved = transformed(large, "cut", args)
        after = image(4096, moved, 4801)
        yield row("cut", "boundary/maximum-full-cut", args, before, after,
                  rings=moved, align=7, session="maximum-roundtrip")
        yield row("cut", "metamorphic/full-cut-inverse", [0, 65520, 65520], after,
                  before, rings=large, align=7, session="maximum-roundtrip")
        empty = {65520: [], 0: []}
        yield row("cut", "boundary/empty-high-head", [0, 65520, 65520],
                  image(4096, empty, 4802), rings=empty, align=1)
    if "bulk" in families:
        for args in ([0, 16, 65504], [0, 16, 16], [0, 65504, 65504],
                     [0, 32768, 65504], [0, 16, 32768]):
            moved = transformed(large, "bulk", args)
            yield row("bulk", "boundary/maximum-interval", args, before,
                      image(4096, moved, 4801), rings=moved, align=7)
        singleton = {65520: [0]}
        yield row("bulk", "boundary/zero-member-high-head", [65520, 0, 0],
                  image(4096, singleton, 4803), rings=singleton, align=1)
        empty = {0: [], 16: []}
        yield row("bulk", "boundary/empty-refusal", [0, 16, 16],
                  image(2, empty, 4804), rings=empty, result=INVALID)


def expected_record(index, item):
    left = bytes([0xD7]) * (32 + item["alignment"])
    right = bytes([0x9B]) * 32
    return dict(index=index, family=item["family"], label=item["label"],
                args=item["args"], length=item["length"], alignment=item["alignment"],
                session=item["session"], result=item["result"],
                before=(left + item["before"] + right).hex(),
                after=(left + item["after"] + right).hex(),
                decoded_rings={str(head): decode(item["after"], head) for head in item["rings"]})


def check_bindings(report):
    assert report["schema"] == SCHEMA and report["status"] == "PASS"
    assert report["families"] == sorted(report["build_reports"]) and report["families"]
    assert set(report["families"]) <= set(EXPORTS)
    assert report["source_inputs"] == [native.identity(__file__), native.identity(native.__file__)]
    assert report["loaded_libraries"] == len(report["families"])
    assert report["new_subject_compiles"] == 0 and report["new_guest_executions"] == 0
    assert report["default_runtime_integrated"] is False and report["full_linux_acceptance"] == "HOLD"
    for identity in report["source_inputs"] + list(report["build_reports"].values()):
        assert native.identity(identity["path"]) == identity
    for family, identity in report["build_reports"].items():
        build = json.loads(Path(identity["path"]).read_bytes())
        assert build["exports"] == {EXPORTS[family]: {"parameters": [7, 1, 1, 1], "effects": 14}}
        native.verify_build(build)


def replay(report):
    check_bindings(report)
    assert native.identity(report["observations"]["path"]) == report["observations"]
    counts, families, rings, continuity, previous_session = Counter(), Counter(), 0, 0, None
    with gzip.open(report["observations"]["path"], "rt") as stream:
        for index, item in enumerate(cases(report["families"])):
            expected = expected_record(index, item)
            assert json.loads(next(stream)) == expected
            counts[item["label"]] += 1
            families[item["family"]] += 1
            rings += len(item["rings"])
            if item["session"] is not None and item["session"] == previous_session:
                continuity += 1
            previous_session = item["session"]
        assert stream.read() == ""
    assert report["native_calls"] == report["native_returns"] == report["passed_native_calls"] == sum(counts.values())
    assert report["retained_continuity_checks"] == continuity
    assert report["calls_by_contract"] == dict(sorted(counts.items()))
    assert report["calls_by_family"] == dict(sorted(families.items()))
    assert report["ring_decodes"] == rings
    return dict(status="PASS", records_replayed=sum(counts.values()), ring_decodes=rings,
                new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cut-build-report", type=Path)
    parser.add_argument("--bulk-build-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    if args.verify_only:
        print(json.dumps(replay(json.loads(args.verify_only.read_bytes())), sort_keys=True))
        return
    paths = {family: path.resolve() for family, path in
             (("cut", args.cut_build_report), ("bulk", args.bulk_build_report)) if path}
    if not paths or not args.output:
        parser.error("At least one native build report and a fresh --output are required")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="FAIL", families=sorted(paths), output=str(output),
                  source_inputs=[native.identity(__file__), native.identity(native.__file__)],
                  build_reports={family: native.identity(path) for family, path in paths.items()},
                  native_calls=0, native_returns=0, passed_native_calls=0, loaded_libraries=0,
                  new_subject_compiles=0, new_guest_executions=0, default_runtime_integrated=False,
                  full_linux_acceptance="HOLD")
    counts, family_counts, decoded_count, retained, continuity = Counter(), Counter(), 0, None, 0
    try:
        loaded = {}
        for family, path in paths.items():
            build = json.loads(path.read_bytes())
            assert build["exports"] == {EXPORTS[family]: {"parameters": [7, 1, 1, 1], "effects": 14}}
            loaded[family] = native.Loaded(build)
            report["loaded_libraries"] += 1
        log = output / "observations.jsonl.gz"
        with log.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as stream:
            for index, item in enumerate(cases(report["families"])):
                expected = expected_record(index, item)
                before = bytes.fromhex(expected["before"])
                if item["session"] is not None and retained and retained[0] == item["session"]:
                    memory = retained[1]
                    assert memory.raw == before, ("retained history discontinuity", index)
                    continuity += 1
                else:
                    memory = C.create_string_buffer(before, len(before))
                address = C.addressof(memory) + 32 + item["alignment"]
                assert address % 8 == item["alignment"]
                observed_before = memory.raw.hex()
                report["native_calls"] += 1
                result = loaded[item["family"]][EXPORTS[item["family"]]](
                    address, item["length"], *item["args"])
                report["native_returns"] += 1
                after = memory.raw
                body = after[32 + item["alignment"]:-32]
                actual = {**expected, "before": observed_before, "result": result,
                          "after": after.hex(), "decoded_rings":
                          {str(head): decode(body, head) for head in item["rings"]}}
                stream.write((json.dumps(actual, sort_keys=True) + "\n").encode())
                assert actual == expected, (index, item["label"], item["args"], result)
                assert actual["decoded_rings"] == {str(head): members for head, members in item["rings"].items()}
                counts[item["label"]] += 1
                family_counts[item["family"]] += 1
                decoded_count += len(item["rings"])
                report["passed_native_calls"] += 1
                retained = (item["session"], memory)
        for provider in loaded.values():
            provider.check()
        report.update(status="PASS", observations=native.identity(log), ring_decodes=decoded_count,
                      calls_by_contract=dict(sorted(counts.items())),
                      calls_by_family=dict(sorted(family_counts.items())),
                      retained_continuity_checks=continuity)
        report["saved_replay"] = replay(report)
    except BaseException as error:
        report["status"], report["error"] = "FAIL", repr(error)
        raise
    finally:
        native.save(output / "report.json", report)
    print(json.dumps({key: report[key] for key in
        ("status", "native_calls", "calls_by_family", "ring_decodes", "retained_continuity_checks",
         "loaded_libraries", "new_subject_compiles", "saved_replay")}, sort_keys=True))


if __name__ == "__main__":
    main()
