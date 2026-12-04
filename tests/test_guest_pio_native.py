#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent positional transaction model and protected memory observations."""
import ctypes as C
import hashlib
import json
import mmap
from pathlib import Path
import random
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from test_guest_io_native import LOCK, U64, state, guarded, check
from build_guest_fcntl import text_section


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compile_subject(compiler, source, output, scalar=False):
    data = source.read_bytes()
    a = subprocess.check_output([compiler], input=data, env={"PATH": ""}, timeout=15)
    b = subprocess.check_output([compiler], input=data, env={"PATH": ""}, timeout=15)
    assert a == b and a
    obj, so = output.with_suffix(".o"), output.with_suffix(".so")
    obj.write_bytes(a)
    assert not subprocess.check_output(["nm", "-u", obj]).strip()
    subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", so, obj], check=True)
    assert text_section(obj)[1] == text_section(so)[1]
    lib = C.CDLL(str(so.resolve()))
    fn = lib.guest_pio_admit if scalar else lib.f0
    fn.restype = C.c_uint64 if scalar else C.c_uint32
    fn.argtypes = [C.c_uint64] * 3 if scalar else [C.c_void_p, C.c_size_t] * 3
    name = str(source.relative_to(ROOT)) if source.is_relative_to(ROOT) else str(source)
    return fn, {"source": name, "source_sha256": sha(data), "object_sha256": sha(a),
                "native_text_sha256": sha(text_section(obj)[1]), "shared_text_identical": True,
                "empty_path_identical_compiles": 2}


def transaction(op, offset, count, before, user):
    generation, size, cursor = struct.unpack_from("<3Q", before)
    assert op in (0, 1) and 0 <= count <= 4096 and len(user) == count
    assert 0 <= offset <= (1 << 63) - 1 - count
    amount = min(count, max(0, (4096 if op else size) - offset))
    after, result_user = before, user
    if op and count and not amount:
        reply, result = struct.pack("<4Q", 7, 0, 0, 0), -28
    elif op and amount and generation == U64:
        reply, result = struct.pack("<4Q", 6, 0, 0, 0), -5
    else:
        data = bytearray(before[24:])
        if op and amount:
            if offset > size:
                data[size:offset] = bytes(offset - size)
            data[offset:offset + amount] = user[:amount]
            after = state(generation + 1, max(size, offset + amount), cursor, data)
        payload = bytes(data[offset:offset + amount]) if not op else b""
        if not op:
            result_user = payload + user[amount:]
        next_generation = generation + int(op == 1 and amount > 0)
        reply = struct.pack("<4Q", 0, amount, cursor, next_generation) + payload
        result = amount
    q = struct.pack("<6Q", op, count, generation, size, cursor, offset)
    q += reply.ljust(4128, b"?") + after
    assert len(q) == 8296
    return q, result, after, result_user


def admission_campaign(fn):
    calls = 0
    for nr in (0, 17, 18, 19, U64):
        for offset in (0, 1, 4095, 4096, (1 << 63) - 2, (1 << 63) - 1, 1 << 63, U64):
            for count in (0, 1, 2, 4095, 4096, 4097, U64):
                want = (-38 if nr not in (17, 18) else -22
                        if offset > (1 << 63) - 1 or count > 4096 or count > (1 << 63) - 1 - offset
                        else nr - 17)
                assert C.c_int64(fn(nr, offset, count)).value == want
                calls += 1
    return calls


def commit_campaign(fn):
    rnd = random.Random(2026120417)
    calls = 0
    samples = [(0, 0, 0, 0, 0), (0, 3, 1, 0, 8), (1, 3, 1, 8, 5),
               (1, 4090, 5, 4094, 8), (0, 4096, 19, 0, 4096),
               (1, 4096, 19, 0, 4096), (0, 4096, 19, 4095, 4096),
               (0, 1, 0, (1 << 63) - 1, 0), (1, 1, 0, (1 << 63) - 1, 0),
               (0, 1, 0, (1 << 63) - 2, 1), (1, 1, 0, 4096, 1)]
    samples += [(rnd.randrange(2), rnd.randrange(4097), rnd.randrange(4097),
                 rnd.randrange(8193), rnd.randrange(4097)) for _ in range(160)]
    for op, size, cursor, offset, count in samples:
        data = bytes(rnd.randrange(256) for _ in range(4096))
        before, user = state(17, size, cursor, data), bytes(rnd.randrange(256) for _ in range(count))
        q, result, after, user_after = transaction(op, offset, count, before, user)
        check(fn, q, before, user, result, after, user_after)
        calls += 1
    data = bytes((i * 37 + 5) & 255 for i in range(4096))
    for op in (0, 1):
        before, user = state(41, 4096, 17, data), b"P" * 8
        q, result, after, user_after = transaction(op, 100, 8, before, user)
        for offset in (0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 4176, 4184, 4192, 8295):
            damaged = bytearray(q); damaged[offset] ^= 1
            check(fn, damaged, before, user, -5)
            calls += 1
        if not op:
            for offset in (80, 87):
                damaged = bytearray(q); damaged[offset] ^= 1
                check(fn, damaged, before, user, -5)
                calls += 1
        for length in (0, 8295, 8297):
            check(fn, q[:length].ljust(length, b"?"), before, user, -5)
            calls += 1
        for length in (0, 4119, 4121):
            check(fn, q, before[:length].ljust(length, b"?"), user, -5)
            calls += 1
        for length in (0, 7, 9, 4097):
            check(fn, q, before, user[:length].ljust(length, b"?"), -5)
            calls += 1
    for op in (0, 1):
        for n in (0, 1):
            before, user = state(U64, 1, 0, data), b"?" * n
            q, result, after, user_after = transaction(op, 0, n, before, user)
            check(fn, q, before, user, result, after, user_after)
            calls += 1
    return calls


def protected_commit(fn):
    prot = C.CDLL(None, use_errno=True).mprotect
    prot.argtypes = [C.c_void_p, C.c_size_t, C.c_int]; prot.restype = C.c_int
    page = mmap.PAGESIZE
    calls = 0
    for op in (0, 1):
        for damaged in (False, True):
            before, user = state(9, 4096, 17, b"A" * 4096), b"B" * 4096
            q, result, after, user_after = transaction(op, 0, len(user), before, user)
            if damaged:
                q = q[:-1] + bytes([q[-1] ^ 1]); result, after, user_after = -5, before, user
            with mmap.mmap(-1, 10 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mapping:
                base = C.addressof(C.c_char.from_buffer(mapping))
                qp, sp, up = base + 3 * page - len(q), base + 6 * page - len(before), base + 8 * page
                C.memmove(qp, q, len(q)); C.memmove(sp, before, len(before)); C.memmove(up, user, len(user))
                assert prot(base, 3 * page, mmap.PROT_READ) == 0
                for i in (3, 6, 7, 9):
                    assert prot(base + i * page, page, 0) == 0
                if not op or damaged:
                    assert prot(base + 4 * page, 2 * page, mmap.PROT_READ) == 0
                if op or damaged:
                    assert prot(up, page, mmap.PROT_READ) == 0
                actual = C.c_int32(fn(qp, len(q), sp, len(before), up, len(user))).value
                assert actual == result
                assert C.string_at(sp, len(before)) == after and C.string_at(up, len(user)) == user_after
                calls += 1
    for op, offset, n in ((0, 0, 0), (1, (1 << 63) - 1, 0), (0, 4096, 16)):
        before, user = state(9, 1, 0, b"A" * 4096), b"B" * n
        q, result, after, user_after = transaction(op, offset, n, before, user)
        with mmap.mmap(-1, 7 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mapping:
            base = C.addressof(C.c_char.from_buffer(mapping))
            qp, sp, up = base, base + 3 * page, base + 6 * page
            C.memmove(qp, q, len(q)); C.memmove(sp, before, len(before))
            assert prot(base, 6 * page, mmap.PROT_READ) == 0
            assert prot(up, page, 0) == 0
            assert C.c_int32(fn(qp, len(q), sp, len(before), up, n)).value == 0
            assert C.string_at(sp, len(before)) == before
            calls += 1
    return calls


def main(compiler, output):
    compiler = str(Path(compiler).resolve())
    out = Path(output).resolve(); out.mkdir(parents=True, exist_ok=False)
    assert sha(Path(compiler).read_bytes()) == LOCK
    funcs, records = {}, {}
    for name in ("admit", "commit"):
        funcs[name], records[name] = compile_subject(compiler, ROOT / f"src/x86_guest_pio_{name}.hepta",
                                                    out / name, name == "admit")
    counts = {"admission": admission_campaign(funcs["admit"]),
              "commit": commit_campaign(funcs["commit"]), "protected": protected_commit(funcs["commit"])}
    mutations = {
        "omit-user-store": ("commit", b"  _ = buffer.store(user_byte_u,user_byte_i,user_byte_value)\n", b""),
        "omit-state-store": ("commit", b"  _ = buffer.store(state_byte_s,state_byte_i,state_byte_value)\n", b""),
        "ignore-cursor": ("commit", b"compare.eq(compare_headers_sp,compare_headers_pos)",
                           b"compare.eq(compare_headers_sp,compare_headers_sp)"),
        "read-generation": ("commit", b"select(result_written,result_one,result_zero)",
                              b"select(result_nonzero,result_one,result_zero)"),
        "ignore-staged-byte": ("commit", b"compare.eq(compare_byte_actual,compare_byte_expected)",
                                b"compare.eq(compare_byte_actual,compare_byte_actual)"),
        "offset-overflow": ("admit", b"compare.le(rc,remaining)", b"compare.eq(rc,rc)"),
    }
    rejected = []
    for label, (name, old, new) in mutations.items():
        data = (ROOT / f"src/x86_guest_pio_{name}.hepta").read_bytes(); assert data.count(old) == 1
        source = out / f"{label}.hepta"; source.write_bytes(data.replace(old, new))
        fn, record = compile_subject(compiler, source, out / label, name == "admit")
        assert record["native_text_sha256"] != records[name]["native_text_sha256"]
        try:
            {"admit": admission_campaign, "commit": commit_campaign}[name](fn)
        except AssertionError:
            rejected.append(label)
        else:
            raise AssertionError(f"independent positional model accepted {label}")
    report = {"status": "PASS", "compiler_sha256": LOCK, "calls": counts,
              "mutation_controls_rejected": rejected, "subjects": records,
              "observer_inputs": {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in (
                  Path(__file__), ROOT / "tests/test_guest_io_native.py", ROOT / "tests/build_guest_fcntl.py",
                  ROOT / "tests/build_guest_pwrite.py")}, "full_linux_acceptance": "HOLD"}
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": "PASS", "calls": counts, "mutations": len(rejected)}))


if __name__ == "__main__":
    main(*sys.argv[1:])
