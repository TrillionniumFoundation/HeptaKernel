#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent streaming oracle for native HIA Multiboot map canonicalization."""
from __future__ import annotations

import argparse
import ctypes
import io
import json
import mmap
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

from test_pmm_multi_arena import (COMPILER_SHA, ROOT, U64, PAGE, sha, setword,
                                 load, invoke, compile_hia, text_bytes)
from test_pmm_multi_init import model as init_model, invoke as init_invoke, space as init_space

SOURCE = ROOT / "src/multiboot_mmap.hepta"
SEED = 2026120403


def record(base=0x400000, size=16 * PAGE, kind=1, attributes=None):
    body = struct.pack("<QQI", base, size, kind)
    if attributes is not None:
        body += struct.pack("<I", attributes)
    return struct.pack("<I", len(body)) + body


def request(raw=b"", op=1):
    return struct.pack("<4Q", 1, op, len(raw), 0) + raw


def canonical(req):
    if len(req) < 32:
        return 2, None
    version, op, extent, reserved = struct.unpack_from("<4Q", req)
    if (version != 1 or op not in (0, 1) or extent > 3584 or reserved
            or len(req) != 32 + extent):
        return 2, None
    stream = io.BytesIO(req[32:])
    rows = []
    while True:
        prefix = stream.read(4)
        if not prefix:
            break
        if len(prefix) != 4 or len(rows) == 128:
            return 3, None
        size = struct.unpack("<I", prefix)[0]
        if size not in (20, 24):
            return 3, None
        body = stream.read(size)
        if len(body) != size:
            return 3, None
        rows.append(body + b"\x01\0\0\0" if size == 20 else body)
    return 0, b"".join(rows)


def model(req, rlen, before):
    if rlen != 24:
        return 1, None, before
    status, output = canonical(req)
    if status:
        return status, struct.pack("<3Q", status, 0, 0), before
    op = struct.unpack_from("<Q", req, 8)[0]
    if op == 0:
        return 0, struct.pack("<3Q", 0, len(output), len(output) // 24), before
    if len(before) != len(output):
        return 4, struct.pack("<3Q", 4, len(output), len(output) // 24), before
    return 0, struct.pack("<3Q", 0, len(output), len(output) // 24), output


def space(req):
    status, out = canonical(req)
    return b"\xbd" * (len(out) if not status else 48)


def directed():
    raw = record() + record(0x600000, 17 * PAGE, 2, 0x81234567) + record(0x900000, PAGE, 1, 0)
    valid = request(raw)
    for op in (0, 1):
        for data in (b"", record(), record(attributes=0), record(attributes=1),
                     record(attributes=2), record(attributes=3), record(attributes=U64 & 0xFFFFFFFF), raw):
            req = request(data, op)
            yield req, 24, space(req)
            yield req, 24, b""
    for size in range(len(raw) + 1):
        req = request(raw[:size])
        yield req, 24, space(req)
    for size in range(33):
        yield valid[:size], 24, b"\xbd" * 72
    for length in (0, 1, 8, 16, 23, 25, 32):
        yield valid, length, space(valid)
    for offset, values in ((0, (0, 2, U64)), (8, (2, U64)),
                           (16, (0, 1, 3585, U64)), (24, (1, U64))):
        for value in values:
            yield setword(valid, offset, value), 24, space(valid)
    for size in (0, 1, 4, 19, 21, 23, 25, 28, 0xFFFFFFFF):
        req = request(record() + struct.pack("<I", size) + bytes(28))
        yield req, 24, b"\xbd" * 24
    for count in (127, 128, 129):
        for data in (record(), record(attributes=0xFFFFFFFF)):
            req = request(data * count)
            yield req, 24, space(req)
    for length in (0, 71, 73, 3073):
        yield valid, 24, b"\xbd" * length
    # Canonicalization preserves semantic errors; the admission/initializer layer rejects them.
    for base, length in ((0, 0), (U64, 1), (U64, U64), (0, U64)):
        req = request(record(base, length, 0xFFFFFFFF, 0xFFFFFFFF))
        yield req, 24, space(req)


def model_suite(library, initializer):
    native = load(library)
    cases = 0
    counts = {str(i): 0 for i in range(5)}

    def check(req, before, rlen=24):
        nonlocal cases
        expected = model(req, rlen, before)
        observed = invoke(native, req, before, rlen)
        assert observed == expected, (cases, req.hex(), len(before), observed[:2], expected[:2])
        counts[str(expected[0])] += 1
        cases += 1
        return expected

    for req, rlen, before in directed():
        check(req, before, rlen)
    for seed in range(32):
        rng = random.Random(SEED + seed)
        for _ in range(64):
            rows = [record(rng.getrandbits(64), rng.getrandbits(64), rng.getrandbits(32),
                           None if rng.randrange(2) else rng.getrandbits(32)) for _ in range(rng.randrange(17))]
            raw = b"".join(rows)
            if raw and rng.randrange(3) == 0:
                raw = raw[:rng.randrange(len(raw))]
            req = request(raw, rng.randrange(2))
            before = space(req)
            if rng.randrange(5) == 0:
                before += b"\xbd"
            check(req, before)

    init = load(initializer)
    interop = 0
    for attrs in (None, 0, 1, 2, 3, 5, 0xFFFFFFFF):
        for extra in ((0x800000, PAGE, 1), (0x401001, 1, 2), (U64, 1, 1), (0, 0, 1)):
            raw = record() + record(*extra, attributes=attrs)
            req = request(raw)
            rc, _, canonical_rows = check(req, space(req))
            assert rc == 0
            reserved = struct.pack("<2Q", 0x402001, 1)
            init_req = (struct.pack("<8Q", 1, 1, 0x400000, 0x900000,
                                    len(canonical_rows) // 24, 1, 0, 0)
                        + canonical_rows + reserved)
            before = init_space(init_req)
            expected = init_model(init_req, 32, before)
            assert init_invoke(init, init_req, before) == expected
            interop += 1
    assert min(counts.values()) > 0
    return dict(cases=cases, by_status=counts, random_seeds=32, randomized_streams=2048,
                native_initializer_compositions=interop, max_records=128,
                max_raw_bytes=3584, max_canonical_bytes=3072)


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
            unchanged = before == after
            r = Guarded(req, True, start)
            o = Guarded(b"\xa7" * rlen, rlen != 24, start)
            s = Guarded(before, unchanged, start)
            try:
                result = native(r.ptr, r.size, o.ptr, o.size, s.ptr, s.size)
                assert result == status and r.snapshot() == req and s.snapshot() == after
                assert o.snapshot() == (reply if reply is not None else b"\xa7" * rlen)
                count += 1
                readonly += unchanged
            finally:
                r.close(); o.close(); s.close()
    return dict(cases=count, readonly_output_cases=readonly,
                exact_start_and_end_guards=True, inaccessible_zero_lengths=True)


def mutation_controls(compiler, directory):
    source = SOURCE.read_bytes()
    broken = request(record() + struct.pack("<I", 21) + bytes(21))
    specs = [
        ("disable-legacy",
         b'emit_rows__attributes__one:u8 = const() {"value":1}',
         b'emit_rows__attributes__one:u8 = const() {"value":0}', request(record()), 24),
        ("erase-extended-attributes",
         b'emit_rows__copied__legacy:bool = compare.eq(emit_rows__copied__size,emit_rows__copied__twenty)',
         b'emit_rows__copied__legacy:bool = const() {"value":true}', request(record(attributes=3)), 24),
        ("skip-late-records",
         b'scan_rows__scan__done:bool = compare.eq(scan_rows__scan__at,scan_rows__scan__end)',
         b'only_one:u64 = const() {"value":1}\n  scan_rows__scan__done:bool = compare.ge(scan_rows__scan__rows,only_one)', broken, 24),
        ("erase-row-body",
         b'emit_rows__byte__octet:u8 = buffer.load(emit_rows__byte__req,emit_rows__byte__sa)',
         b'emit_rows__byte__octet:u8 = const() {"value":0}', request(record()), 24),
    ]
    results = {}
    for name, old, new, req, size in specs:
        assert source.count(old) == 1
        mutated = source.replace(old, new)
        obj, lib = directory / (name + ".o"), directory / (name + ".so")
        obj.write_bytes(compile_hia(compiler, mutated))
        subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", str(lib), str(obj)], check=True)
        before = b"\xbd" * size
        expected = model(req, 24, before)
        observed = invoke(load(lib), req, before)
        assert observed != expected, (name, "mutant escaped independent oracle")
        results[name] = dict(status="DETECTED", expected_status=expected[0], observed_status=observed[0],
                             source_sha256=sha(mutated), object_sha256=sha(obj.read_bytes()))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--initializer", type=Path)
    parser.add_argument("--object", type=Path)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "build/multiboot-mmap-report.json")
    parser.add_argument("--guard-worker", action="store_true")
    args = parser.parse_args()
    if args.guard_worker:
        print(json.dumps(guarded_suite(args.library)))
        return
    assert args.initializer is not None
    report = dict(schema="heptakernel.multiboot-mmap.v1", status="FAIL", full_linux_acceptance="HOLD",
                  source_sha256=sha(SOURCE.read_bytes()), seed=SEED)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    try:
        if args.object:
            text = text_bytes(args.object)
            assert text == text_bytes(args.library)
            assert not subprocess.check_output(["nm", "-u", str(args.object)]).strip()
            report.update(object_sha256=sha(args.object.read_bytes()), text_sha256=sha(text))
        report["native_model"] = model_suite(args.library, args.initializer)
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
            with tempfile.TemporaryDirectory(prefix="multiboot-mmap-controls-") as tmp:
                report["negative_controls"] = mutation_controls(compiler, Path(tmp))
        report["status"] = "PASS"
    finally:
        args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
