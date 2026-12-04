#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent union/subtraction oracle for native HIA firmware PMM discovery."""
from __future__ import annotations

import argparse
import ctypes
import json
import mmap
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

from test_pmm_multi_arena import (COMPILER_SHA, ROOT, U64, LIMIT, PAGE, arena, pack,
                                 load, setword, sha, compile_hia, text_bytes,
                                 decode as decode_pmm, request as pmm_request,
                                 invoke as invoke_pmm, model as model_pmm)

SOURCE = ROOT / "src/pmm_multi_init.hepta"
SEED = 2026120402


def request(maps=((0x400000, 16 * PAGE, 1, 1),), reservations=(),
            low=0x400000, high=0x500000, op=1):
    return (struct.pack("<8Q", 1, op, low, high, len(maps), len(reservations), 0, 0)
            + b"".join(struct.pack("<QQII", *row) for row in maps)
            + b"".join(struct.pack("<QQ", *row) for row in reservations))


def union(intervals):
    result = []
    for start, end in sorted(intervals):
        if start >= end:
            continue
        if result and start <= result[-1][1]:
            result[-1] = result[-1][0], max(end, result[-1][1])
        else:
            result.append((start, end))
    return result


def subtract(available, blocked):
    """Subtract sorted interval sets; independent of the HIA endpoint sweep."""
    result = []
    for start, end in available:
        cursor = start
        for first, last in blocked:
            if last <= cursor or first >= end:
                continue
            if first > cursor:
                result.append((cursor, first))
            cursor = max(cursor, last)
            if cursor >= end:
                break
        if cursor < end:
            result.append((cursor, end))
    return result


def discover(req):
    if len(req) < 64:
        return 2, None
    version, op, low, high, nm, nr, p0, p1 = struct.unpack_from("<8Q", req)
    if (version != 1 or op not in (0, 1) or nm > 128 or nr > 128 or p0 or p1
            or len(req) != 64 + 24 * nm + 16 * nr):
        return 2, None
    if not (low < high <= LIMIT and low % PAGE == high % PAGE == 0):
        return 3, None
    maps = [struct.unpack_from("<QQII", req, 64 + 24 * i) for i in range(nm)]
    reserves = [struct.unpack_from("<QQ", req, 64 + 24 * nm + 16 * i) for i in range(nr)]
    if any(length == 0 or start + length > U64
           for start, length, *_ in [*maps, *reserves]):
        return 3, None
    green = [(max(start, low), min(start + length, high))
             for start, length, kind, attrs in maps
             if attrs & 1 and kind == 1 and not attrs & 2]
    red = [(max(start, low), min(start + length, high))
           for start, length, kind, attrs in maps
           if attrs & 1 and (kind != 1 or attrs & 2)]
    red += [(max(start, low), min(start + length, high)) for start, length in reserves]
    free = subtract(union(green), union(red))
    regions = []
    for start, end in free:
        cursor = (start + PAGE - 1) // PAGE * PAGE
        end = end // PAGE * PAGE
        while cursor < end:
            pages = min(65536, (end - cursor) // PAGE)
            regions.append((cursor, pages))
            if len(regions) > 32:
                return 5, None
            cursor += pages * PAGE
    if not regions:
        return 4, None
    return 0, regions


def model(req, rlen, before):
    if rlen != 32:
        return 1, None, before
    status, regions = discover(req)
    if status:
        return status, struct.pack("<4Q", status, 0, 0, 0), before
    output = pack([arena(base, pages) for base, pages in regions])
    needed, count, total = len(output), len(regions), sum(pages for _, pages in regions)
    op = struct.unpack_from("<Q", req, 8)[0]
    if op == 0:
        return 0, struct.pack("<4Q", 0, needed, count, total), before
    if len(before) != needed:
        return 6, struct.pack("<4Q", 6, needed, count, total), before
    return 0, struct.pack("<4Q", 0, needed, count, total), output


def space(req, fill=0xBD):
    status, rows = discover(req)
    if status:
        return bytes([fill]) * 517
    return bytes([fill]) * len(pack([arena(base, pages) for base, pages in rows]))


def invoke(native, req, before, rlen=32):
    inputs = ctypes.create_string_buffer(b"\x91" * 32 + req + b"\x91" * 32)
    output = ctypes.create_string_buffer(b"\xa7" * (32 + rlen + 32))
    state = ctypes.create_string_buffer(b"\xb3" * 32 + before + b"\xb3" * 32)
    original_request = bytes(inputs)
    status = native(ctypes.addressof(inputs) + 32, len(req),
                    ctypes.addressof(output) + 32, rlen,
                    ctypes.addressof(state) + 32, len(before))
    assert bytes(inputs) == original_request, "request mutated"
    assert bytes(output)[:32] == b"\xa7" * 32
    assert bytes(output)[32 + rlen:32 + rlen + 32] == b"\xa7" * 32
    assert bytes(state)[:32] == b"\xb3" * 32
    assert bytes(state)[32 + len(before):32 + len(before) + 32] == b"\xb3" * 32
    reply = bytes(output)[32:32 + rlen]
    if rlen != 32:
        assert reply == b"\xa7" * rlen
        reply = None
    return status, reply, bytes(state)[32:32 + len(before)]


def directed():
    base = 0x400000
    ordinary = request()
    valid = space(ordinary)
    for op in (0, 1):
        yield setword(ordinary, 8, op), 32, valid
        yield setword(ordinary, 8, op), 32, b""
    for rlen in (0, 1, 8, 16, 24, 31, 33, 40):
        yield ordinary, rlen, valid
    for size in (0, 1, 24, 63, 64, 65, 87, 89, 200):
        yield ordinary[:size] if size < len(ordinary) else ordinary + bytes(size - len(ordinary)), 32, valid
    for at, values in ((0, (0, 2, U64)), (8, (2, U64)),
                       (16, (base + 1, 0x500000, LIMIT, U64)),
                       (24, (base, base + 1, LIMIT + PAGE, U64)),
                       (32, (129, U64)), (40, (129, U64)),
                       (48, (1, U64)), (56, (1, U64))):
        for value in values:
            yield setword(ordinary, at, value), 32, valid
    for length in (0, len(valid) - 1, len(valid) + 1, 264481):
        yield ordinary, 32, b"\xfe" * length
    yield request(maps=()), 32, valid
    for attrs in (0, 1, 2, 3, 5, 0xFFFFFFFF):
        for kind in (0, 1, 2, 3, 4, 5, 0xFFFFFFFF):
            req = request(maps=((base, 3 * PAGE, kind, attrs),))
            yield req, 32, space(req)
    # Two half-page rows must be unioned before alignment; a one-byte gap must exclude the page.
    for gap in (0, 1):
        req = request(maps=((base + 2000 + gap, 3 * PAGE - 2000 - gap, 1, 1),
                            (base, 2000, 1, 1)))
        yield req, 32, space(req)
    # Every byte on either side of a page edge, including a crossing reservation.
    for start in (0, 1, PAGE - 1, PAGE, PAGE + 1, 2 * PAGE - 1,
                  4 * PAGE - 1, 4 * PAGE, 5 * PAGE - 1, 5 * PAGE):
        for length in (1, 2, PAGE - 1, PAGE, PAGE + 1):
            req = request(maps=((base, 5 * PAGE, 1, 1),), reservations=((base + start, length),))
            yield req, 32, space(req)
    for bad in ((U64, 1), (U64 - 1, 2), (base, 0)):
        for attrs in (0, 1):
            req = request(maps=((base, PAGE, 1, 1), (*bad, 1, attrs)))
            yield req, 32, valid
        req = request(reservations=((base + PAGE, 1), bad))
        yield req, 32, valid
    # Out-of-window records are still checked; valid irrelevant reservations have no effect.
    req = request(reservations=((U64 - 1, 1), (0, base)))
    yield req, 32, space(req)
    # Usable overlaps, disabled exclusions, unknown active types and persistent RAM.
    for extra in ((base + 1, PAGE, 2, 0), (base + 1, PAGE, 2, 1),
                  (base + 1, PAGE, 1, 3), (base + 1, PAGE, 0, 1),
                  (base + 1, PAGE, 1, 1), (base + 1, PAGE, 1, 2)):
        req = request(maps=((base, 5 * PAGE, 1, 1), extra))
        yield req, 32, space(req)
    for pages in (1, 7, 8, 9, 65535, 65536, 65537, 32 * 65536, 32 * 65536 + 1):
        req = request(maps=((base, pages * PAGE, 1, 1),), high=base + pages * PAGE)
        yield req, 32, space(req)
        yield setword(req, 8, 0), 32, b""
    # Exact fragmentation limit, independent of the chunk-size splitting limit.
    for count in (31, 32, 33):
        req = request(maps=((base, (2 * count - 1) * PAGE, 1, 1),),
                      reservations=tuple((base + (2 * i + 1) * PAGE, PAGE) for i in range(count - 1)))
        assert discover(req)[0] == (5 if count == 33 else 0)
        yield req, 32, space(req)
    # Maximum row counts, huge holes, and final physical page below the 52-bit limit.
    req = request(maps=tuple((base + i, 4 * PAGE, 1, 1) for i in range(128)),
                  reservations=tuple((base + 2 * PAGE + i, 1) for i in range(128)))
    yield req, 32, space(req)
    req = request(maps=((0, PAGE, 1, 1), (LIMIT - PAGE, PAGE, 1, 1)), low=0, high=LIMIT)
    yield req, 32, space(req)
    req = request(maps=((0, LIMIT, 1, 1),), low=0, high=LIMIT)
    yield req, 32, b"\xbd" * 264480


def model_suite(library, allocator):
    native = load(library)
    cases = 0
    counts = {str(i): 0 for i in range(7)}
    successes = []

    def check(req, before, rlen=32):
        nonlocal cases
        expected = model(req, rlen, before)
        observed = invoke(native, req, before, rlen)
        assert observed == expected, (cases, req.hex(), len(before), observed[:2], expected[:2])
        cases += 1
        counts[str(expected[0])] += 1
        if expected[0] == 0 and expected[2] != before:
            successes.append((req, expected[2]))
        return expected

    for req, rlen, before in directed():
        check(req, before, rlen)
    # Reproducible overlapping byte ranges, independent ordering and non-page-aligned edges.
    for seed in range(32):
        rng = random.Random(SEED + seed)
        for _ in range(64):
            base = rng.choice((0, 0x400000, LIMIT - 64 * PAGE))
            extent = rng.randint(2, 48) * PAGE
            maps = [(base, extent, 1, 1)]
            for _ in range(rng.randrange(9)):
                start = base + rng.randrange(extent + PAGE)
                size = rng.randrange(1, 4 * PAGE)
                maps.append((start, size, rng.choice((1, 1, 2, 5)), rng.randrange(8)))
            reserves = [(base + rng.randrange(extent + PAGE), rng.randrange(1, 2 * PAGE))
                        for _ in range(rng.randrange(9))]
            rng.shuffle(maps)
            rng.shuffle(reserves)
            req = request(maps, reserves, base, base + extent, rng.randrange(2))
            before = space(req, rng.randrange(256))
            if rng.randrange(5) == 0:
                before = before[:-1]
            check(req, before)
            if rng.randrange(3) == 0:
                req = setword(req, rng.choice((64, 72, len(req) - 8)), U64)
                check(req, before)

    interop = calls = 0
    allocation = load(allocator)
    for _, state in successes:
        rows = decode_pmm(state)
        assert rows is not None
        total = sum(r["pages"] for r in rows)
        query = pmm_request(2, 0)
        assert invoke_pmm(allocation, query, state) == model_pmm(query, 24, state)
        calls += 1
        if total > 64 or interop >= 48:
            continue
        initial = state
        addresses = []
        for _ in range(total):
            req = pmm_request()
            got = invoke_pmm(allocation, req, state)
            assert got == model_pmm(req, 24, state) and got[0] == 0
            addresses.append(struct.unpack("<3Q", got[1])[1])
            state = got[2]
            calls += 1
        got = invoke_pmm(allocation, pmm_request(), state)
        assert got == model_pmm(pmm_request(), 24, state) and got[0] == 5
        calls += 1
        assert len(set(addresses)) == total
        for address in reversed(addresses):
            req = pmm_request(1, address)
            got = invoke_pmm(allocation, req, state)
            assert got == model_pmm(req, 24, state) and got[0] == 0
            state = got[2]
            calls += 1
        assert state == initial
        interop += 1
    assert min(counts.values()) > 0, counts
    return dict(cases=cases, by_status=counts, random_seeds=32, randomized_maps=2048,
                allocator_full_lifecycles=interop, allocator_native_calls=calls,
                maximum_state_bytes=264480, maximum_arena_count=32)


def guarded_suite(library):
    native = load(library)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    libc.mprotect.restype = ctypes.c_int
    page = mmap.PAGESIZE

    class Guarded:
        def __init__(self, data, readonly, start):
            self.size = len(data)
            count = max(1, (self.size + page - 1) // page)
            self.mapping = mmap.mmap(-1, (count + 2) * page)
            self.base = ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
            assert libc.mprotect(self.base, page, 0) == 0
            assert libc.mprotect(self.base + (count + 1) * page, page, 0) == 0
            self.ptr = self.base + page if start and self.size else self.base + (count + 1) * page - self.size
            if self.size:
                ctypes.memmove(self.ptr, data, self.size)
            if readonly:
                assert libc.mprotect(self.base + page, count * page, mmap.PROT_READ) == 0

        def snapshot(self):
            return ctypes.string_at(self.ptr, self.size) if self.size else b""

        def close(self):
            assert libc.mprotect(self.base, len(self.mapping), mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.mapping.close()

    count = readonly = 0
    for start in (False, True):
        for req, rlen, before in directed():
            status, reply, after = model(req, rlen, before)
            unchanged = after == before
            r = Guarded(req, True, start)
            o = Guarded(b"\xa7" * rlen, rlen != 32, start)
            s = Guarded(before, unchanged, start)
            try:
                result = native(r.ptr, r.size, o.ptr, o.size, s.ptr, s.size)
                assert result == status and r.snapshot() == req and s.snapshot() == after
                assert o.snapshot() == (reply if reply is not None else b"\xa7" * rlen)
                count += 1
                readonly += unchanged
            finally:
                r.close(); o.close(); s.close()
    return dict(cases=count, readonly_state_cases=readonly, exact_start_and_end_guards=True,
                inaccessible_zero_lengths=True)


def mutation_controls(compiler, directory):
    original = SOURCE.read_bytes()
    good = request(reservations=((0x401001, 1),))
    late = request(maps=((0x400000, 5 * PAGE, 1, 1), (U64, 1, 1, 0)))
    persistent = request(maps=((0x400000, 5 * PAGE, 1, 1), (0x401001, 1, 1, 3)))
    specs = [
        ("skip-late-validation",
         b'validate_records__scan__more:bool = compare.lt(validate_records__scan__i,validate_records__scan__rows)',
         b'only_one:u64 = const() {"value":1}\n  validate_records__scan__more:bool = compare.lt(validate_records__scan__i,only_one)', late),
        ("ignore-reservations",
         b'boundary__reservation__denied:bool = bool.or(boundary__reservation__blocked,boundary__reservation__contains)',
         b'boundary__reservation__denied:bool = bool.or(boundary__reservation__blocked,boundary__reservation__blocked)', good),
        ("admit-persistent-memory",
         b'boundary__classify__nvbit:u64 = const() {"value":8589934592}',
         b'boundary__classify__nvbit:u64 = const() {"value":0}', persistent),
        ("wrong-rounding",
         b'emit_run__rounded__round:u64 = const() {"value":4095}',
         b'emit_run__rounded__round:u64 = const() {"value":0}', good),
        ("dirty-bitmap",
         b'write_arena__byte__z:u8 = const() {"value":0}',
         b'write_arena__byte__z:u8 = const() {"value":1}', request()),
    ]
    results = {}
    for name, old, new, req in specs:
        assert original.count(old) == 1
        mutant = original.replace(old, new)
        obj, lib = directory / (name + ".o"), directory / (name + ".so")
        obj.write_bytes(compile_hia(compiler, mutant))
        subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", str(lib), str(obj)], check=True)
        before = space(req)
        expected = model(req, 32, before)
        observed = invoke(load(lib), req, before)
        assert observed != expected, (name, "mutant escaped the independent oracle")
        results[name] = dict(status="DETECTED", expected_status=expected[0], observed_status=observed[0],
                             source_sha256=sha(mutant), object_sha256=sha(obj.read_bytes()))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--allocator", type=Path)
    parser.add_argument("--object", type=Path)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "build/pmm-multi-init-report.json")
    parser.add_argument("--guard-worker", action="store_true")
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guarded_suite(args.library)))
        return
    assert args.allocator is not None
    report = dict(schema="heptakernel.pmm-multi-init.v1", status="FAIL",
                  full_linux_acceptance="HOLD", single_owner_only=True,
                  source_sha256=sha(SOURCE.read_bytes()), seed=SEED)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    try:
        if args.object:
            objtext, libtext = text_bytes(args.object), text_bytes(args.library)
            assert objtext == libtext
            assert not subprocess.check_output(["nm", "-u", str(args.object)]).strip()
            report.update(object_sha256=sha(args.object.read_bytes()), text_sha256=sha(objtext))
        report["native_model"] = model_suite(args.library, args.allocator)
        guarded = subprocess.run([sys.executable, str(Path(__file__).resolve()),
                                  "--library", str(args.library.resolve()), "--guard-worker"],
                                 capture_output=True, text=True, timeout=120)
        assert guarded.returncode == 0, (guarded.returncode, guarded.stdout, guarded.stderr)
        report["guard_pages"] = json.loads(guarded.stdout)
        if args.compiler:
            compiler = args.compiler.resolve()
            assert sha(compiler.read_bytes()) == COMPILER_SHA
            first = compile_hia(compiler, SOURCE.read_bytes())
            second = compile_hia(compiler, SOURCE.read_bytes())
            assert first == second
            if args.object:
                assert first == args.object.read_bytes()
            report["compiler_sha256"] = COMPILER_SHA
            report["empty_path_rebuilds"] = 2
            with tempfile.TemporaryDirectory(prefix="pmm-init-controls-") as tmp:
                report["negative_controls"] = mutation_controls(compiler, Path(tmp))
        report["status"] = "PASS"
    finally:
        args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
