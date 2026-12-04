#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent interval/set model for the native multi-arena HIA allocator."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import mmap
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/pmm_multi_arena.hepta"
MAGIC = 3552580688320940353
LAYOUT_MAGIC = int.from_bytes(b"HKMA0001", "little")
U64 = (1 << 64) - 1
LIMIT = 1 << 52
PAGE = 4096
COMPILER_SHA = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
SEED = 2026120401


def sha(data):
    return hashlib.sha256(data).hexdigest()


def request(op=0, argument=1, unused0=0, unused1=0):
    return struct.pack("<4Q", op, argument, unused0, unused1)


def arena(base, pages, reserved=0, used=()):
    occupied = set(used) | set(range(reserved))
    assert 1 <= pages <= 65536 and all(0 <= p < pages for p in occupied)
    bitmap = bytearray((pages + 7) // 8)
    for p in occupied:
        bitmap[p // 8] |= 1 << (p % 8)
    return struct.pack("<8Q", MAGIC, pages, base, reserved,
                       pages - len(occupied), 0, 0, 0) + bitmap


def pack(arenas):
    offsets = [32 + 8 * len(arenas)]
    for value in arenas:
        offsets.append(offsets[-1] + len(value))
    return (struct.pack("<3Q", LAYOUT_MAGIC, 1, len(arenas))
            + struct.pack("<" + "Q" * len(offsets), *offsets)
            + b"".join(arenas))


def setword(data, offset, value):
    result = bytearray(data)
    struct.pack_into("<Q", result, offset, value)
    return bytes(result)


def decode(data):
    """Decode to sets, then check the sorted physical interval partition."""
    if not 24 <= len(data) <= 264480:
        return None
    magic, version, count = struct.unpack_from("<3Q", data)
    if (magic, version) != (LAYOUT_MAGIC, 1) or not 1 <= count <= 32:
        return None
    header_end = 32 + count * 8
    if len(data) < header_end:
        return None
    offsets = struct.unpack_from("<" + "Q" * (count + 1), data, 24)
    if offsets[0] != header_end or offsets[-1] != len(data):
        return None
    rows = []
    for start, end in zip(offsets, offsets[1:]):
        if not header_end <= start <= end <= len(data) or end - start < 64:
            return None
        magic, pages, base, reserved, free, p0, p1, p2 = struct.unpack_from(
            "<8Q", data, start)
        if not (magic == MAGIC and 1 <= pages <= 65536
                and 0 <= reserved <= pages and 0 <= free <= pages - reserved
                and base % PAGE == 0 and base < LIMIT
                and base + pages * PAGE <= LIMIT and (p0, p1, p2) == (0, 0, 0)
                and end - start == 64 + (pages + 7) // 8):
            return None
        used = {8 * i + bit for i, octet in enumerate(data[start + 64:end])
                for bit in range(8) if octet & (1 << bit)}
        if not set(range(reserved)).issubset(used) or any(i >= pages for i in used):
            return None
        available = set(range(pages)) - used
        if len(available) != free:
            return None
        rows.append(dict(start=start, end=end, base=base, pages=pages,
                         reserved=reserved, used=used, available=available))
    intervals = sorted((r["base"], r["base"] + r["pages"] * PAGE) for r in rows)
    if any(a[1] > b[0] for a, b in zip(intervals, intervals[1:])):
        return None
    return rows


def model(req, rlen, before):
    def fail(status):
        return status, struct.pack("<3Q", status, 0, U64), before

    if rlen != 24:
        return 1, None, before
    if len(req) != 32:
        return fail(2)
    op, argument, b, c = struct.unpack("<4Q", req)
    if op not in (0, 1, 2):
        return fail(3)
    if b or c:
        return fail(6)
    if op == 0 and not (1 <= argument <= 1 << 40 and argument.bit_count() == 1):
        return fail(6)
    if op == 1 and (argument >= LIMIT or argument % PAGE):
        return fail(7)
    if op == 2 and argument:
        return fail(6)
    rows = decode(before)
    if rows is None:
        return fail(4)
    if op == 2:
        return 0, struct.pack("<3Q", 0, sum(len(r["available"]) for r in rows), U64), before
    for index, row in enumerate(rows):
        if op == 0:
            candidates = sorted(p for p in row["available"]
                                if (row["base"] // PAGE + p) % argument == 0)
            if not candidates:
                continue
            page = candidates[0]
            new_used = row["used"] | {page}
        else:
            if not row["base"] <= argument < row["base"] + row["pages"] * PAGE:
                continue
            page = (argument - row["base"]) // PAGE
            if page < row["reserved"] or page not in row["used"]:
                return fail(7)
            new_used = row["used"] - {page}
        replacement = arena(row["base"], row["pages"], row["reserved"], new_used)
        result = before[:row["start"]] + replacement + before[row["end"]:]
        address = row["base"] + page * PAGE
        return 0, struct.pack("<3Q", 0, address, index), result
    return fail(5 if op == 0 else 7)


def load(path):
    native = ctypes.CDLL(str(Path(path).resolve())).f0
    native.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
    native.restype = ctypes.c_uint32
    return native


def invoke(native, req, before, rlen=24):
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
    if rlen != 24:
        assert reply == b"\xa7" * rlen
        reply = None
    return status, reply, bytes(state)[32:32 + len(before)]


def directed_cases():
    zones = [arena(0x503000, 3, 1), arena(0x701000, 17, 2),
             arena(0x900000, 257, 9, [200, 256])]
    valid = pack(zones)
    yield request(2, 0), 24, valid
    for alignment in (1, 2, 4, 8, 16, 64, 256, 65536, 1 << 40):
        yield request(0, alignment), 24, valid
    for bad in (0, 3, 6, (1 << 40) + 1, 1 << 41, U64):
        yield request(0, bad), 24, valid
    for op in (0, 1, 2, 3, U64):
        for unused in (0, 1, U64):
            yield request(op, 0, unused, 0), 24, valid
            yield request(op, 0, 0, unused), 24, valid
    for size in (0, 1, 8, 16, 23, 25, 32):
        yield request(), size, valid
    for size in (0, 1, 8, 16, 24, 31, 33, 64):
        yield bytes(size), 24, valid
    for size in (0, 1, 16, 23, 24, 31, 32, 39, 40, 63, 64):
        yield request(), 24, bytes(size)
    for address in (0, 0x503000, 0x504000, 0x900000 + 200 * PAGE,
                    0x900000 + 256 * PAGE, 0x900000 + 257 * PAGE,
                    LIMIT, U64, 0x900001):
        yield request(1, address), 24, valid
    for value in (0, 2, 33, U64):
        yield request(), 24, setword(valid, 16, value)
    yield request(), 24, setword(valid, 0, 0)
    yield request(), 24, setword(valid, 8, 2)
    yield request(), 24, valid[:-1]
    yield request(), 24, valid + b"\0"
    offsets = struct.unpack_from("<4Q", valid, 24)
    for tableword in range(4):
        for corrupt in (0, 24, offsets[0], len(valid) + 1, U64):
            yield request(), 24, setword(valid, 24 + 8 * tableword, corrupt)
    for offset in offsets[:-1]:
        for word, value in ((0, 0), (8, 0), (8, 65537), (16, 1),
                            (16, LIMIT), (16, LIMIT - PAGE), (24, U64),
                            (32, U64), (40, 1), (48, 1), (56, 1)):
            yield request(), 24, setword(valid, offset + word, value)
        corrupt = bytearray(valid)
        corrupt[offset + 64] &= ~1  # a protected prefix bit
        yield request(), 24, bytes(corrupt)
    # A late invalid arena must prevent any early allocation or release.
    for op, arg in ((0, 1), (1, 0x503000 + PAGE), (2, 0)):
        live = pack([arena(0x503000, 3, 1, [1]), *zones[1:]])
        last = struct.unpack_from("<Q", live, 40)[0]
        yield request(op, arg), 24, setword(live, last + 56, 1)
    for pair in ((0x400000, 0x401000), (0x401000, 0x400000),
                 (0x400000, 0x400000), (0x400000, 0x402000)):
        yield request(), 24, pack([arena(pair[0], 2), arena(pair[1], 2)])
    yield request(), 24, pack([arena(LIMIT - 3 * PAGE, 3, 2), arena(0, 1)])
    yield request(0, 1 << 40), 24, pack([arena(0, 1), arena(LIMIT - PAGE, 1)])
    tail = bytearray(pack([arena(0x400000, 9, 1)]))
    tail[-1] |= 0x80
    yield request(), 24, bytes(tail)
    # All-arena validation must also reject a late overlap after an early fit.
    yield request(), 24, pack([arena(0x100000, 3), arena(0x500000, 17),
                              arena(0x50F000, 257)])


def run_model(library, single_arena=None):
    native = load(library)
    cases = 0
    counts = {str(i): 0 for i in range(8)}

    def check(req, state, rlen=24):
        nonlocal cases
        wanted = model(req, rlen, state)
        got = invoke(native, req, state, rlen)
        assert got == wanted, (cases, req.hex(), rlen, len(state), got[:2], wanted[:2])
        counts[str(wanted[0])] += 1
        cases += 1
        return got

    for req, rlen, state in directed_cases():
        check(req, state, rlen)
    rng = random.Random(SEED)
    trace_steps = 0
    for seed in range(32):
        sizes = [rng.choice((1, 2, 3, 7, 8, 9, 17, 31, 64, 257))
                 for _ in range(1 + seed)]
        regions = [(0x400000 + i * 0x200000, n, rng.randrange(n + 1))
                   for i, n in enumerate(sizes)]
        rng.shuffle(regions)  # selection order is table order, not address order
        state = pack([arena(base, n, r) for base, n, r in regions])
        live = set()
        for _ in range(160):
            roll = rng.random()
            if roll < 0.55:
                req = request(0, rng.choice((1, 1, 1, 2, 4, 8, 16, 256)))
            elif roll < 0.8 and live:
                req = request(1, rng.choice(sorted(live)))
            elif roll < 0.9:
                req = request(1, rng.randrange(4096) * PAGE)
            else:
                req = request(2, 0)
            rc, reply, after = check(req, state)
            if rc == 0:
                op = struct.unpack_from("<Q", req)[0]
                address = struct.unpack_from("<Q", reply, 8)[0]
                if op == 0:
                    assert address not in live, "duplicate physical allocation"
                    live.add(address)
                if op == 1:
                    live.remove(address)
            state = after
            trace_steps += 1
        for address in sorted(live):
            state = check(request(1, address), state)[2]
        assert state == pack([arena(base, n, r) for base, n, r in regions])
    for _ in range(1200):
        regions = [arena(0x100000 + i * 0x200000,
                         rng.choice((1, 7, 9, 17, 257)), 1) for i in range(1 + rng.randrange(8))]
        state = bytearray(pack(regions))
        for _ in range(1 + rng.randrange(3)):
            state[rng.randrange(len(state))] ^= 1 << rng.randrange(8)
        check(request(rng.choice((0, 2)), rng.choice((0, 1))), bytes(state))
    # Maximum bitmap length, maximum count, and the full maximum packed extent.
    for n in (1, 7, 8, 9, 65535, 65536):
        state = pack([arena(0x100000, n, 1)])
        check(request(2, 0), state)
        after = check(request(), state)[2]
        if n > 1:
            assert check(request(1, 0x101000), after)[2] == state
    full = pack([arena(i * 0x10000000, 65536, 65536) for i in range(32)])
    assert len(full) == 264480
    check(request(2, 0), full)
    check(request(), full)

    interoperability_calls = 0
    if single_arena:
        old = load(single_arena)
        state = pack([arena(0x403000, 17, 3), arena(0x800000, 257, 9)])
        for _ in range(12):
            state = check(request(), state)[2]
        for row in decode(state):
            req = ctypes.create_string_buffer(struct.pack("<4Q", 3, 0, 0, 0))
            out = ctypes.create_string_buffer(16)
            raw = state[row["start"]:row["end"]]
            buf = ctypes.create_string_buffer(raw)
            assert old(req, 32, out, 16, buf, len(raw)) == 0
            assert struct.unpack("<2Q", out.raw) == (0, len(row["available"]))
            assert buf.raw[:len(raw)] == raw
            interoperability_calls += 1
    assert min(counts.values()) > 0, counts
    return dict(cases=cases, by_status=counts, trace_seeds=32,
                trace_steps=trace_steps, single_arena_interoperability_calls=interoperability_calls)


def run_guards(library):
    native = load(library)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    libc.mprotect.restype = ctypes.c_int
    page = mmap.PAGESIZE

    class Guarded:
        def __init__(self, data, readonly=False, at_start=False):
            self.size = len(data)
            count = max(1, (self.size + page - 1) // page)
            self.mapping = mmap.mmap(-1, (count + 2) * page)
            self.base = ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
            assert libc.mprotect(self.base, page, 0) == 0
            assert libc.mprotect(self.base + (count + 1) * page, page, 0) == 0
            self.ptr = self.base + page if at_start else self.base + (count + 1) * page - self.size
            if self.size:
                ctypes.memmove(self.ptr, data, self.size)
            if readonly:
                assert libc.mprotect(self.base + page, count * page, mmap.PROT_READ) == 0

        def snapshot(self):
            return ctypes.string_at(self.ptr, self.size) if self.size else b""

        def close(self):
            assert libc.mprotect(self.base, len(self.mapping), mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.mapping.close()

    cases = list(directed_cases())
    cases += [(request(), 24, pack([arena(0x400000, 65536, 9)]))]
    count = readonly_count = 0
    for at_start in (False, True):
        for req, rlen, before in cases:
            status, output, after = model(req, rlen, before)
            readonly = after == before
            r = Guarded(req, readonly=True, at_start=at_start)
            o = Guarded(b"\xa7" * rlen, at_start=at_start)
            s = Guarded(before, readonly=readonly, at_start=at_start)
            try:
                got = native(r.ptr, r.size, o.ptr, o.size, s.ptr, s.size)
                assert got == status and r.snapshot() == req and s.snapshot() == after
                assert o.snapshot() == (output if output is not None else b"\xa7" * rlen)
                count += 1
                readonly_count += readonly
            finally:
                r.close(); o.close(); s.close()
    return dict(cases=count, readonly_state_cases=readonly_count,
                exact_start_and_end_guards=True)


def text_bytes(path):
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "text"
        subprocess.run(["objcopy", "--only-section=.text", "-O", "binary",
                        str(path), str(out)], check=True, capture_output=True)
        result = out.read_bytes()
        assert result
        return result


def compile_hia(compiler, source):
    result = subprocess.run([str(compiler)], input=source, env={"PATH": ""},
                            capture_output=True, timeout=30)
    assert result.returncode == 0 and result.stdout, result.stderr
    return result.stdout


def controls(compiler, output):
    original = SOURCE.read_bytes()
    good = pack([arena(0x400000, 3, 1), arena(0x600000, 17, 2)])
    later = setword(good, struct.unpack_from("<Q", good, 32)[0] + 56, 1)
    overlap = pack([arena(0x400000, 3), arena(0x401000, 17)])
    incorrect_free = setword(good, struct.unpack_from("<Q", good, 24)[0] + 32, 1)
    specs = [
        ("skip-later-validation",
         b'validate_state__scan__more:bool = compare.lt(validate_state__scan__i,validate_state__scan__n)',
         b'only_first:u64 = const() {"value":1}\n  validate_state__scan__more:bool = compare.lt(validate_state__scan__i,only_first)', later),
        ("skip-overlap-check",
         b'validate_state__overlaps__ok:bool = call(validate_state__overlaps__state,validate_state__overlaps__o,validate_state__overlaps__i) {"function":"disjoint_prior"}',
         b'validate_state__overlaps__ok:bool = const() {"value":true}', overlap),
        ("skip-bitmap-check",
         b'validate_zone__bitmap__ok:bool = call(validate_zone__bitmap__state,validate_zone__bitmap__o,validate_zone__bitmap__pages,validate_zone__bitmap__reserved,validate_zone__bitmap__free) {"function":"validate_bitmap"}',
         b'validate_zone__bitmap__ok:bool = const() {"value":true}', incorrect_free),
        ("no-bitmap-write",
         b'toggle_page__start__after:u8 = bit.xor(toggle_page__start__before,toggle_page__start__mask)',
         b'toggle_page__start__after:u8 = bit.or(toggle_page__start__before,toggle_page__start__before)', good),
    ]
    results = {}
    for name, old, new, state in specs:
        assert original.count(old) == 1
        mutant = original.replace(old, new)
        obj = output / (name + ".o")
        lib = output / (name + ".so")
        obj.write_bytes(compile_hia(compiler, mutant))
        subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", str(lib), str(obj)], check=True)
        observed = invoke(load(lib), request(), state)
        expected = model(request(), 24, state)
        assert observed != expected, (name, "mutant escaped independent model")
        results[name] = dict(status="DETECTED", expected_status=expected[0],
                             observed_status=observed[0],
                             source_sha256=sha(mutant), object_sha256=sha(obj.read_bytes()))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--object", type=Path)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--single-arena", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "build/pmm-multi-arena-report.json")
    parser.add_argument("--guard-worker", action="store_true")
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(run_guards(args.library)))
        return
    report = dict(schema="heptakernel.pmm-multi-arena.v1", status="FAIL",
                  full_linux_acceptance="HOLD", single_owner_only=True,
                  source_sha256=sha(SOURCE.read_bytes()), seed=SEED)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    try:
        if args.object:
            objtext, libtext = text_bytes(args.object), text_bytes(args.library)
            assert objtext == libtext
            report.update(object_sha256=sha(args.object.read_bytes()), text_sha256=sha(objtext))
            assert not subprocess.check_output(["nm", "-u", str(args.object)]).strip()
        report["native_model"] = run_model(args.library, args.single_arena)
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
            with tempfile.TemporaryDirectory(prefix="pmm-multi-controls-") as tmp:
                report["negative_controls"] = controls(compiler, Path(tmp))
        report["status"] = "PASS"
    finally:
        args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
