#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native capture-to-user-frame construction; no host privileged execution."""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
import mmap
from pathlib import Path
import random
import resource
import struct
import subprocess
import sys

from test_pmm_multi_arena import compile_hia, text_bytes

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/x86_user_return_frame.hepta"
U64 = (1 << 64) - 1
ALLOWED_FLAGS = 0x250FD7
CAPTURE = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "rbx", "rbp", "r12", "r13", "r14", "r15")
RESTORED = ("r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8", "rbp", "rdi", "rsi", "rdx", "rcx", "rbx", "rax")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def request(kind=1, result=0x40000000, rip=0x80000020, flags=0x202, rsp=0x80003000, registers=None):
    captured = {name: (0x91E5000000000000 | ((index + 1) * 0x1122334455)) for index, name in enumerate(CAPTURE)}
    if registers is not None:
        captured.update(registers)
    if kind == 1:
        captured.update(rcx=rip, r11=flags)
    else:
        result = 0
    return struct.pack("<22Q", kind, result & U64, rip, 0x43, flags, rsp, 0x3B, *(captured[name] for name in CAPTURE))


def word(data, index, value):
    result = bytearray(data)
    struct.pack_into("<Q", result, index * 8, value & U64)
    return bytes(result)


def model(raw, reply_length, before):
    def refuse(code):
        return code, struct.pack("<2Q", code, 0), before

    if reply_length != 16:
        return 1, None, before
    if len(raw) != 176:
        return refuse(2)
    if len(before) != 160:
        return refuse(3)
    kind, result, rip, cs, flags, rsp, ss, *values = struct.unpack("<22Q", raw)
    if kind not in (1, 2):
        return refuse(4)
    if cs != 0x43 or ss != 0x3B:
        return refuse(7)
    if not 4096 <= rip < 1 << 47:
        return refuse(5)
    if not 4096 <= rsp < 1 << 47:
        return refuse(6)
    if flags & ~ALLOWED_FLAGS or flags & 0x202 != 0x202:
        return refuse(8)
    saved = dict(zip(CAPTURE, values))
    if kind == 1:
        if saved["rcx"] != rip:
            return refuse(9)
        if saved["r11"] != flags:
            return refuse(10)
        saved["rax"] = result
    elif result:
        return refuse(11)
    frame = [saved[name] for name in RESTORED] + [rip, cs, flags, rsp, ss]
    return 0, struct.pack("<2Q", 0, 20), struct.pack("<20Q", *frame)


def cases():
    before = b"\xA9" * 160
    for kind in (1, 2):
        base = request(kind=kind, flags=0x10202 if kind == 2 else 0x202)
        yield base, 16, before
        for index in range(64):
            flags = 0x202 ^ (1 << index)
            yield request(kind=kind, flags=flags), 16, before
        for location in (0, 1, 4095, 4096, 4097, (1 << 47) - 1, 1 << 47, U64):
            yield request(kind=kind, rip=location), 16, before
            yield request(kind=kind, rsp=location), 16, before
        for index in (0, 1, 3, 6):
            for value in (0, 1, 2, 3, 0x10, 0x18, 0x3B, 0x43, U64):
                yield word(base, index, value), 16, before
        for length in range(0, 185):
            yield (base + b"\xEF" * 9)[:length], 16, before
        for length in range(0, 25):
            yield base, length, before
        for length in range(0, 169):
            yield base, 16, b"\xA9" * length
        for name in CAPTURE:
            for value in (0, 1, U64, 1 << 63):
                yield word(base, 7 + CAPTURE.index(name), value), 16, before
    rng = random.Random(0x1E7E2026)
    for i in range(256):
        flags = 0x202 | (rng.getrandbits(22) & ALLOWED_FLAGS)
        kind = 1 + (i % 2)
        raw = request(kind=kind, flags=flags, result=rng.getrandbits(64),
                      rip=rng.randrange(4096, 1 << 47), rsp=rng.randrange(4096, 1 << 47),
                      registers={name: rng.getrandbits(64) for name in CAPTURE})
        yield raw, 16, rng.randbytes(160)


def load(path):
    fn = C.CDLL(str(Path(path).resolve())).f0
    fn.argtypes = [C.c_void_p, C.c_uint64] * 3
    fn.restype = C.c_uint32
    return fn


def invoke(fn, raw, reply_length, before):
    request_buffer = C.create_string_buffer(b"\x91" * 32 + raw + b"\x91" * 32)
    reply = C.create_string_buffer(b"\xA7" * (64 + reply_length))
    output = C.create_string_buffer(b"\xB3" * 32 + before + b"\xB3" * 32)
    original = request_buffer.raw, reply.raw, output.raw
    code = fn(C.addressof(request_buffer) + 32, len(raw), C.addressof(reply) + 32, reply_length,
              C.addressof(output) + 32, len(before))
    assert request_buffer.raw == original[0]
    assert reply.raw[:32] == original[1][:32] and reply.raw[32 + reply_length:] == original[1][32 + reply_length:]
    assert output.raw[:32] == original[2][:32] and output.raw[32 + len(before):] == original[2][32 + len(before):]
    result = reply.raw[32:32 + reply_length]
    if reply_length != 16:
        assert result == b"\xA7" * reply_length
        result = None
    return code, result, output.raw[32:32 + len(before)]


def guards(fn):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    page = mmap.PAGESIZE

    class Buffer:
        def __init__(self, data, readonly, start):
            self.size = len(data)
            self.mapping = mmap.mmap(-1, page * 3)
            self.base = C.addressof(C.c_char.from_buffer(self.mapping))
            self.ptr = self.base + page if start else self.base + 2 * page - self.size
            assert libc.mprotect(self.base, page, 0) == 0
            assert libc.mprotect(self.base + 2 * page, page, 0) == 0
            if data:
                C.memmove(self.ptr, data, self.size)
            if readonly:
                assert libc.mprotect(self.base + page, page, mmap.PROT_READ) == 0

        def snapshot(self):
            return C.string_at(self.ptr, self.size) if self.size else b""

        def close(self):
            assert libc.mprotect(self.base, 3 * page, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            self.mapping.close()

    count = readonly_outputs = 0
    for start in (False, True):
        for raw, length, before in cases():
            code, reply, after = model(raw, length, before)
            q, r, s = Buffer(raw, True, start), Buffer(b"\xA7" * length, reply is None, start), Buffer(before, after == before, start)
            try:
                assert fn(q.ptr, q.size, r.ptr, r.size, s.ptr, s.size) == code
                assert q.snapshot() == raw and s.snapshot() == after
                assert r.snapshot() == (reply if reply is not None else b"\xA7" * length)
                count += 1
                readonly_outputs += after == before
            finally:
                q.close(); r.close(); s.close()
    dead, reply = Buffer(b"", True, False), Buffer(b"\xA7" * 16, False, False)
    try:
        assert fn(dead.ptr, 176, dead.ptr, 15, dead.ptr, 160) == 1
        assert fn(dead.ptr, 175, reply.ptr, 16, dead.ptr, 160) == 2
        assert reply.snapshot() == struct.pack("<2Q", 2, 0)
        assert fn(dead.ptr, 176, reply.ptr, 16, dead.ptr, 159) == 3
        assert reply.snapshot() == struct.pack("<2Q", 3, 0)
    finally:
        dead.close(); reply.close()
    return dict(calls=count, readonly_outputs=readonly_outputs, inaccessible_preflights=3,
                exact_start_and_end_guards=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compiler", type=Path)
    ap.add_argument("--output", type=Path)
    ap.add_argument("--guard-worker", type=Path)
    args = ap.parse_args()
    if args.guard_worker is not None:
        print(json.dumps(guards(load(args.guard_worker)), sort_keys=True)); return
    if args.compiler is None or args.output is None:
        ap.error("--compiler and --output are required")
    compiler, out = args.compiler.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    inputs = [SOURCE, Path(__file__).resolve(), ROOT / "tests/test_pmm_multi_arena.py", ROOT / "compatibility/hia-toolchain-lock.json", compiler]
    frozen = {str(p): sha(p.read_bytes()) for p in inputs}
    report = dict(schema="heptakernel.user-return-frame-native.v1", status="FAIL", inputs=frozen,
                  privileged_return_executed_on_host=False, full_linux_acceptance="HOLD")
    try:
        assert sha(compiler.read_bytes()) == json.loads(inputs[3].read_text())["compiler_sha256"]
        source = SOURCE.read_bytes()
        obj = compile_hia(compiler, source)
        assert obj == compile_hia(compiler, source)
        path, lib = out / "frame.o", out / "frame.so"
        path.write_bytes(obj)
        subprocess.run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", str(lib), str(path)], check=True)
        assert not subprocess.check_output(["nm", "-u", path]).strip()
        assert text_bytes(path) == text_bytes(lib)
        fn = load(lib)
        statuses, calls = set(), 0
        for raw, length, before in cases():
            expected = model(raw, length, before)
            assert invoke(fn, raw, length, before) == expected
            statuses.add(expected[0]); calls += 1
        assert statuses == set(range(12))
        report.update(calls=calls, statuses=sorted(statuses), object_sha256=sha(obj), text_sha256=sha(text_bytes(path)), library_sha256=sha(lib.read_bytes()), empty_PATH_identical_compiles=2)
        result = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--guard-worker", str(lib)], capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, (result.returncode, result.stderr)
        report["guards"] = json.loads(result.stdout)
        mutants = {
            "wrong-r12": (b'source_3:usize = const() {"value":144}', b'source_3:usize = const() {"value":152}', request(2)),
            "missing-syscall-result": (b'select(syscall12,result12,rax12)', b'select(syscall12,rax12,rax12)', request(1)),
            "corrupt-fault-rax": (b'select(syscall12,result12,rax12)', b'select(syscall12,result12,result12)', request(2)),
            "mismatched-saved-rcx": (b'compare.eq(rip9,rcx9)', b'compare.eq(rip9,rip9)', word(request(1), 8, 0x80000040)),
            "mismatched-saved-r11": (b'compare.eq(flags10,r11_10)', b'compare.eq(flags10,flags10)', word(request(1), 15, 0x246)),
            "missing-flags-check": (b'compare.eq(unsafe7,zero7)', b'compare.eq(zero7,zero7)', request(2, flags=0x33202)),
            "lost-fault-rf": (b'value_17:u64 = call(q12,source_17) {"function":"read_req"}', b'raw_17:u64 = call(q12,source_17) {"function":"read_req"}\n  rf_mask17:u64 = const() {"value":18446744073709486079}\n  value_17:u64 = bit.and(raw_17,rf_mask17)', request(2, flags=0x10202)),
        }
        report["mutants"] = {}
        for name, (old, new, raw) in mutants.items():
            assert source.count(old) == 1, name
            edited = source.replace(old, new)
            object_path, library = out / (name + ".o"), out / (name + ".so")
            changed = compile_hia(compiler, edited)
            object_path.write_bytes(changed)
            assert text_bytes(object_path) != text_bytes(path)
            subprocess.run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", str(library), str(object_path)], check=True)
            observed, expected = invoke(load(library), raw, 16, b"\xA9" * 160), model(raw, 16, b"\xA9" * 160)
            assert observed != expected, name
            report["mutants"][name] = dict(status="DETECTED", source_sha256=sha(edited), object_sha256=sha(changed), text_sha256=sha(text_bytes(object_path)), expected_frame_sha256=sha(expected[2]), observed_frame_sha256=sha(observed[2]), expected_status=expected[0], observed_status=observed[0])
        assert {str(p): sha(p.read_bytes()) for p in inputs} == frozen
        assert sha(path.read_bytes()) == report["object_sha256"] and sha(lib.read_bytes()) == report["library_sha256"]
        report.update(status="PASS", sources_compiler_and_native_artifacts_revalidated=True)
    finally:
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=report['status'], calls=report['calls'], guarded_calls=report['guards']['calls'], mutants=len(report['mutants']), report=str(out/'report.json')), sort_keys=True))


if __name__ == "__main__":
    main()
