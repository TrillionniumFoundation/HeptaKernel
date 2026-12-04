#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte model for staged native user I/O and all-or-nothing refusal."""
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
U64 = (1 << 64) - 1
HEADER = struct.Struct("<3Q")
LOCK = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compile_subject(compiler, source, output, scalar=False):
    data = source.read_bytes()
    first = subprocess.check_output([compiler], input=data, env={"PATH": ""}, timeout=15)
    second = subprocess.check_output([compiler], input=data, env={"PATH": ""}, timeout=15)
    assert first == second and first
    obj, so = output.with_suffix(".o"), output.with_suffix(".so")
    obj.write_bytes(first)
    assert not subprocess.check_output(["nm", "-u", obj]).strip()
    subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", so, obj], check=True)
    sys.path.insert(0, str(ROOT / "tests"))
    from build_guest_fcntl import text_section
    assert text_section(obj)[1] == text_section(so)[1]
    dll = C.CDLL(str(so.resolve()))
    fn = dll.guest_io_admit if scalar else dll.f0
    fn.restype = C.c_uint64 if scalar else C.c_uint32
    fn.argtypes = ([C.c_uint64] * 5 if scalar else [C.c_void_p, C.c_size_t] * 3)
    source_name = str(source.relative_to(ROOT)) if source.is_relative_to(ROOT) else str(source)
    return fn, {"source": source_name, "source_sha256": sha(data),
                "object_sha256": sha(first), "native_text_sha256": sha(text_section(obj)[1]),
                "shared_text_identical": True, "empty_path_identical_compiles": 2}


def state(generation, size, position, data):
    assert len(data) == 4096
    return HEADER.pack(generation, size, position) + data


def transaction(op, count, before, user):
    """Construct a semantic result independently from the HIA RAM-file code."""
    g, size, pos = HEADER.unpack_from(before)
    assert op in (0, 1) and 0 <= count <= 4096 and len(user) == count
    amount = min(count, 4096 - pos if op else max(0, size - pos))
    after, result_user = before, user
    if op and count and not amount:
        reply, result = struct.pack("<4Q", 7, 0, 0, 0), -28
    elif not amount:
        reply, result = struct.pack("<4Q", 0, 0, pos, g), 0
    elif g == U64:
        reply, result = struct.pack("<4Q", 6, 0, 0, 0), -5
    else:
        data = bytearray(before[24:])
        if op:
            if pos > size:
                data[size:pos] = bytes(pos - size)
            data[pos:pos + amount] = user[:amount]
            newsize = max(size, pos + amount)
            payload = b""
        else:
            payload = bytes(data[pos:pos + amount])
            result_user = payload + user[amount:]
            newsize = size
        after = state(g + 1, newsize, pos + amount, bytes(data))
        reply = struct.pack("<4Q", 0, amount, pos + amount, g + 1) + payload
        result = amount
    q = struct.pack("<5Q", op, count, g, size, pos) + reply.ljust(4128, b"?") + after
    assert len(q) == 8288
    return q, result, after, result_user


def guarded(data):
    return C.create_string_buffer(b"L" * 13 + data + b"R" * 19, len(data) + 32)


def check(fn, q, before, user, expected, after=None, user_after=None):
    qs, ss, us = guarded(q), guarded(before), guarded(user)
    result = C.c_int32(fn(C.addressof(qs) + 13, len(q), C.addressof(ss) + 13, len(before),
                         C.addressof(us) + 13, len(user))).value
    assert result == expected, (result, expected, q[:72].hex())
    assert qs.raw == guarded(q).raw, "read-only transaction changed"
    assert ss.raw == guarded(before if after is None else after).raw, "state or guards changed"
    assert us.raw == guarded(user if user_after is None else user_after).raw, "user or guards changed"


def admission_campaign(fn):
    calls = 0
    for nr in (0, 1, 2, U64):
        for base, span in ((0x600000, 4096), (4096, 0), (4095, 4096),
                           ((1 << 47) - 2, 2), ((1 << 47) - 2, 3), (U64, 2)):
            for address in (0, base, (base - 1) & U64, (base + span - 1) & U64,
                            (base + span) & U64, U64, 1 << 47):
                for count in (0, 1, 2, 4095, 4096, 4097, U64):
                    if nr > 1:
                        want = -38
                    elif not (4096 <= base < 1 << 47 and span <= 4096 and base + span <= 1 << 47):
                        want = -14
                    elif count > 4096:
                        want = -22
                    elif not count:
                        want = 0 if address < 1 << 47 else -14
                    elif not base <= address <= base + span or count > base + span - address:
                        want = -14
                    else:
                        want = count
                    assert C.c_int64(fn(nr, address, count, base, span)).value == want
                    calls += 1
    return calls


def commit_campaign(fn):
    data = bytes((i * 37 + 11) % 256 for i in range(4096))
    calls = 0
    for op in (0, 1):
        for size in (0, 5, 4096):
            for pos in (0, 2, 4094, 4096):
                for n in (0, 1, 2, 7, 255, 4095, 4096):
                    before = state(97, size, pos, data)
                    user = bytes((i * 19 + 5) % 256 for i in range(n))
                    q, result, after, user_after = transaction(op, n, before, user)
                    check(fn, q, before, user, result, after, user_after)
                    calls += 1
    for op in (0, 1):
        before = state(17, 6, 2, data)
        user = b"UVWXYZ"
        q, result, after, user_after = transaction(op, len(user), before, user)
        for offset in (0, 8, 16, 24, 32, 40, 48, 56, 64, 4168, 4176, 4184,
                       4192, 4194, 8287, *(() if op else (72, 75))):
            bad = bytearray(q)
            bad[offset] ^= 0x80
            check(fn, bytes(bad), before, user, -5)
            calls += 1
        for qlen in (0, 39, 72, 4168, 8287, 8289):
            check(fn, q[:qlen].ljust(qlen, b"?"), before, user, -5)
            calls += 1
        for length in (0, 4119, 4121):
            check(fn, q, before[:length].ljust(length, b"?"), user, -5)
            calls += 1
        for length in (0, 5, 7, 4097):
            check(fn, q, before, user[:length].ljust(length, b"?"), -5)
            calls += 1
    for op in (0, 1):
        for n in (0, 1):
            before = state(U64, 1, 0, data)
            user = b"?" * n
            q, result, after, user_after = transaction(op, n, before, user)
            check(fn, q, before, user, result, after, user_after)
            calls += 1
    return calls


def protected_commit(fn):
    prot = C.CDLL(None, use_errno=True).mprotect
    prot.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    prot.restype = C.c_int
    page = mmap.PAGESIZE
    calls = 0
    for op in (0, 1):
        for damaged in (False, True):
            before, user = state(9, 4096, 0, b"A" * 4096), b"B" * 4096
            q, result, after, user_after = transaction(op, len(user), before, user)
            if damaged:
                q = q[:-1] + bytes([q[-1] ^ 1])
                result, after, user_after = -5, before, user
            with mmap.mmap(-1, 10 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mapping:
                base = C.addressof(C.c_char.from_buffer(mapping))
                qp, sp, up = base + 3 * page - len(q), base + 6 * page - len(before), base + 8 * page
                C.memmove(qp, q, len(q)); C.memmove(sp, before, len(before)); C.memmove(up, user, len(user))
                assert prot(base, 3 * page, mmap.PROT_READ) == 0
                for i in (3, 6, 7, 9):
                    assert prot(base + i * page, page, 0) == 0
                if damaged:
                    assert prot(base + 4 * page, 2 * page, mmap.PROT_READ) == 0
                    assert prot(up, page, mmap.PROT_READ) == 0
                actual = C.c_int32(fn(qp, len(q), sp, len(before), up, len(user))).value
                assert actual == result
                assert C.string_at(sp, len(before)) == after and C.string_at(up, len(user)) == user_after
                assert C.c_int32(fn(base + 3 * page, 0, sp, len(before), up, len(user))).value == -5
                calls += 2
    # Zero-count and EOF success perform no stores, including state-header
    # stores of an identical value. User memory may be entirely inaccessible.
    for op, size, pos, n in ((0, 1, 0, 0), (1, 1, 0, 0), (0, 1, 1, 16)):
        before, user = state(9, size, pos, b"A" * 4096), b"B" * n
        q, result, after, user_after = transaction(op, n, before, user)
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


def copy_campaign(fn):
    calls = 0
    for n in (0, 1, 7, 4096, 4120, 4121):
        data = bytes((i * 13) % 256 for i in range(n))
        for m in (0, max(0, n - 1), n, n + 1):
            q, s, scratch = guarded(data), guarded(b"?" * m), guarded(b"")
            got = fn(C.addressof(q) + 13, n, C.addressof(s) + 13, m, C.addressof(scratch) + 13, 0)
            accepted = n == m and n <= 4120
            assert got == (0 if accepted else 1)
            assert s.raw == guarded(data if accepted else b"?" * m).raw and q.raw == guarded(data).raw
            calls += 1
    return calls


def main(compiler, output):
    compiler = str(Path(compiler).resolve())
    out = Path(output).resolve(); out.mkdir(parents=True, exist_ok=False)
    assert sha(Path(compiler).read_bytes()) == LOCK
    records, subjects = {}, {}
    for name in ("admit", "copy", "commit"):
        subjects[name], records[name] = compile_subject(compiler, ROOT / f"src/x86_guest_io_{name}.hepta",
                                                       out / name, name == "admit")
    counts = {"admission": admission_campaign(subjects["admit"]),
              "copy": copy_campaign(subjects["copy"]), "commit": commit_campaign(subjects["commit"]),
              "protected": protected_commit(subjects["commit"])}
    mutations = {
        "omit-user-store": ("commit", b"  _ = buffer.store(user_byte_u,user_byte_i,user_byte_value)\n", b""),
        "omit-state-store": ("commit", b"  _ = buffer.store(state_byte_s,state_byte_i,state_byte_value)\n", b""),
        "ignore-reply-header": ("commit", b"bool.and(compare_headers_abcd,compare_headers_efh)",
                                 b"compare.eq(compare_headers_n,compare_headers_n)"),
        "ignore-staged-byte": ("commit", b"compare.eq(compare_byte_actual,compare_byte_expected)",
                                b"compare.eq(compare_byte_actual,compare_byte_actual)"),
        "copy-noop": ("copy", b"  _ = buffer.store(copy_cd,copy_ci,copy_byte)\n", b""),
        "range-shortcut": ("admit", b"compare.le(rn,room)", b"compare.eq(rn,rn)"),
    }
    rejected = []
    for label, (name, old, new) in mutations.items():
        source = ROOT / f"src/x86_guest_io_{name}.hepta"
        data = source.read_bytes(); assert data.count(old) == 1, label
        mutant = out / f"{label}.hepta"; mutant.write_bytes(data.replace(old, new))
        fn, record = compile_subject(compiler, mutant, out / label, name == "admit")
        assert record["native_text_sha256"] != records[name]["native_text_sha256"]
        try:
            {"admit": admission_campaign, "copy": copy_campaign, "commit": commit_campaign}[name](fn)
        except AssertionError:
            rejected.append(label)
        else:
            raise AssertionError(f"independent model accepted mutant {label}")
    report = {"status": "PASS", "compiler_sha256": LOCK, "calls": counts,
              "mutation_controls_rejected": rejected, "subjects": records,
              "observer_inputs": {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in (
                  Path(__file__), ROOT / "tests/build_guest_fcntl.py",
                  ROOT / "tests/build_guest_pwrite.py")},
              "full_linux_acceptance": "HOLD"}
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": "PASS", "calls": counts, "mutations": len(rejected)}))


if __name__ == "__main__":
    main(*sys.argv[1:])
