#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native coordinated close/dup2/dup3 with Linux raw-syscall comparisons."""
import ctypes as C
import errno
import fcntl
import json
import mmap
import os
from pathlib import Path
import random
import resource
import runpy
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
helpers = runpy.run_path(str(ROOT / "tests/test_vfs_ram_file.py"))
build, bind, sha = (helpers[k] for k in ("build", "bind", "sha"))
Q, R, D, F = (struct.Struct(fmt) for fmt in ("<6Q", "<5Q", "<4Q", "<2Q"))
MAX = (1 << 64) - 1
MASK = (1 << 32) - 1
HIGH = 0xA5C31F4800000000
CLOEXEC = 0x80000
LOCK = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"


def pack(rows, flags):
    assert len(rows) == len(flags)
    return b"".join(D.pack(*r) for r in rows) + b"".join(F.pack(*f) for f in flags)


def decode(state):
    n = len(state) // 48
    return list(D.iter_unpack(state[:32 * n])), list(F.iter_unpack(state[32 * n:]))


def error(code):
    return R.pack(0, -code & MAX, 0, 0, 0)


def valid(row):
    _, obj, mode, reserved = row
    return mode in (0, 1, 2, 3) and bool(mode) == bool(obj) and reserved == 0


def oracle(request, state, cap):
    if cap < R.size:
        return 1, b"", state
    malformed = (2, R.pack(2, 0, 0, 0, 0), state)
    if len(request) != Q.size or len(state) > 64 * 48 or len(state) % 48:
        return malformed
    rows, sides = decode(state)
    nr, oldfd, newfd, flags, sourcegen, targetgen = Q.unpack(request)
    nr, oldfd, newfd, flags = (x & MASK for x in (nr, oldfd, newfd, flags))
    if nr not in (3, 33, 292):
        return 0, error(errno.ENOSYS), state
    if nr == 292 and (flags not in (0, CLOEXEC) or oldfd == newfd):
        return 0, error(errno.EINVAL), state
    if oldfd >= len(rows) or (nr != 3 and newfd >= len(rows)):
        return 0, error(errno.EBADF), state
    gen, obj, mode, _ = rows[oldfd]
    if not valid(rows[oldfd]):
        return malformed
    if not mode or gen != sourcegen:
        return 0, error(errno.EBADF), state
    if sides[oldfd][0] != gen or sides[oldfd][1] not in (0, 1):
        return malformed
    if nr == 3:
        if gen == MAX:
            return 0, error(errno.EOVERFLOW), state
        rows[oldfd] = (gen + 1, 0, 0, 0)
        sides[oldfd] = (gen + 1, 0)
        return 0, R.pack(0, 0, 0, gen + 1, 0), pack(rows, sides)
    if oldfd == newfd:
        if targetgen != gen:
            return 0, error(errno.EBADF), state
        return 0, R.pack(0, 0, oldfd, gen, obj), state
    generation, _, targetmode, _ = rows[newfd]
    if not valid(rows[newfd]):
        return malformed
    if generation != targetgen:
        return 0, error(errno.EBADF), state
    if sides[newfd][0] != generation or sides[newfd][1] not in (0, 1):
        return malformed
    if not targetmode and sides[newfd][1] != 0:
        return malformed
    if generation >= MAX - 1:
        return 0, error(errno.EOVERFLOW), state
    rows[newfd] = (generation + 1, obj, mode, 0)
    sides[newfd] = (generation + 1, int(nr == 292 and flags == CLOEXEC))
    return 0, R.pack(0, 0, newfd, generation + 1, obj), pack(rows, sides)


def guarded(data):
    return C.create_string_buffer(b"L" * 7 + data + b"R" * 13, len(data) + 20)


def check(fn, request, state, cap=40):
    status, expected, after = oracle(request, state, cap)
    q, r, s = guarded(request), guarded(b"?" * cap), guarded(state)
    actual = fn(C.addressof(q) + 7, len(request), C.addressof(r) + 7, cap,
                C.addressof(s) + 7, len(state))
    assert (actual, q.raw, r.raw, s.raw) == (
        status, guarded(request).raw,
        guarded(expected + b"?" * (cap - len(expected))).raw, guarded(after).raw
    ), (request.hex(), state.hex(), actual, status, r.raw.hex(), expected.hex())
    return status, expected, after


def campaign(fn):
    counts = {"accepted": 0, "errno": 0, "malformed": 0, "short": 0}

    def run(q, s, cap=40):
        status, reply, after = check(fn, q, s, cap)
        key = "short" if status == 1 else "malformed" if status == 2 else (
            "errno" if R.unpack(reply)[1] else "accepted")
        counts[key] += 1
        return after

    for n in (0, 1, 2, 3, 17, 64):
        choices = sorted({0, max(n - 1, 0), n, MASK})
        rows = [(3 + i, 101 + i, 1 + i % 3, 0) for i in range(n)]
        sides = [(r[0], i % 2) for i, r in enumerate(rows)]
        state = pack(rows, sides)
        for oldfd in choices:
            for newfd in choices:
                sg = rows[oldfd][0] if oldfd < n else 0
                tg = rows[newfd][0] if newfd < n else 0
                for nr in (3, 33, 292, 0x7FFFFFFF):
                    for flags in (0, 1, CLOEXEC, CLOEXEC | 1, MASK, HIGH):
                        for stale in (False, True):
                            run(Q.pack(HIGH | nr, HIGH | oldfd, HIGH | newfd, flags,
                                       sg ^ (HIGH if stale else 0), tg), state)
    for sg in (0, 1, MAX - 2, MAX - 1, MAX):
        for tg in (0, 1, MAX - 2, MAX - 1, MAX):
            for mode in (0, 1, 3):
                rows = [(sg, 101, 3, 0), (tg, 202 if mode else 0, mode, 0)]
                sides = [(sg, 1), (tg, int(bool(mode)))]
                for nr in (3, 33, 292):
                    for target in (0, 1):
                        for flags in (0, CLOEXEC):
                            run(Q.pack(nr, 0, target, flags, sg, sg if target == 0 else tg), pack(rows, sides))
                run(Q.pack(33, 0, 1, 0, sg, tg ^ HIGH), pack(rows, sides))
    clean = pack([(3, 101, 3, 0), (7, 0, 0, 0)], [(3, 1), (7, 0)])
    for length in range(65):
        for cap in (0, 39, 40, 41):
            run((Q.pack(292, 0, 1, CLOEXEC, 3, 7) + b"x" * 17)[:length], clean, cap)
    for length in (0, 1, 31, 32, 47, 48, 49, 95, 96, 97, 3071, 3072, 3073):
        run(Q.pack(33, 0, 1, 0, 3, 7), (clean + bytes(3073))[:length])
    for slot in (0, 1):
        for row in ((3, 0, 3, 0), (3, 101, 0, 0), (3, 101, 4, 0), (3, 101, 3, 1)):
            for nr in (3, 33, 292):
                rows = [(3, 101, 3, 0), (3, 202, 3, 0)]
                rows[slot] = row
                run(Q.pack(nr, 0, 1, 0, 3, 3), pack(rows, [(3, 1), (3, 1)]))
        for side in ((2, 0), (3, 2), (HIGH | 3, 0), (3, MAX)):
            for nr in (3, 33, 292):
                sides = [(3, 1), (3, 1)]
                sides[slot] = side
                run(Q.pack(nr, 0, 1, 0, 3, 3), pack([(3, 101, 3, 0), (3, 202, 3, 0)], sides))
    # State is never externally repaired between these native calls.
    for seed in range(12):
        rng = random.Random(0xFD033 + seed)
        n = (4, 17, 64)[seed % 3]
        rows = [(1, 101 + i, 3, 0) if i < 3 else (0, 0, 0, 0) for i in range(n)]
        state = pack(rows, [(row[0], i % 2 if row[2] else 0) for i, row in enumerate(rows)])
        for _ in range(512):
            rows, sides = decode(state)
            nr = rng.choice((3, 33, 292, 292))
            source = rng.randrange(3, n) if nr == 3 else rng.randrange(n)
            target = rng.randrange(3, n)
            sg, tg = rows[source][0], rows[target][0]
            if rng.randrange(7) == 0:
                sg ^= HIGH
            if rng.randrange(9) == 0:
                tg ^= HIGH
            flags = rng.choice((0, CLOEXEC, 1))
            state = run(Q.pack(HIGH | nr, HIGH | source, HIGH | target, HIGH | flags, sg, tg), state)
            # Replay with the captured generations must detect mutation, or
            # preserve the documented no-op/refusal result when no mutation occurred.
            run(Q.pack(nr, source, target, flags, sg, tg), state)
    counts["persistent_traces"] = 12
    counts["persistent_steps"] = 6144
    return counts


def protected_edges(fn):
    protect = C.CDLL(None, use_errno=True).mprotect
    protect.argtypes = (C.c_void_p, C.c_size_t, C.c_int)
    protect.restype = C.c_int
    page = mmap.PAGESIZE
    calls = 0
    for nr in (3, 33, 292):
        for malformed in (False, True):
            rows = [(0, 0, 0, 0)] * 64
            rows[62], rows[63] = (3, 101, 3, 0), (7, 202, 2, 0)
            sides = [(0, 0)] * 64
            sides[62], sides[63] = (3, 1), (6 if malformed else 7, 1)
            state = pack(rows, sides)
            source = 63 if nr == 3 else 62
            request = Q.pack(nr, source, 63, CLOEXEC, 7 if nr == 3 else 3, 7)
            with mmap.mmap(-1, 6 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mem:
                base = C.addressof(C.c_char.from_buffer(mem))
                qp, rp, sp = base + page - 48, base + 3 * page - 40, base + 5 * page - len(state)
                C.memmove(qp, request, 48)
                C.memmove(sp, state, len(state))
                assert protect(base, page, mmap.PROT_READ) == 0
                for i in (1, 3, 5):
                    assert protect(base + i * page, page, 0) == 0
                status, reply, after = oracle(request, state, 40)
                assert fn(qp, 48, rp, 40, sp, len(state)) == status
                assert C.string_at(rp, 40) == reply and C.string_at(sp, len(state)) == after
                assert fn(base + page, 0, base + 3 * page, 0, base + 5 * page, 0) == 1
                assert fn(base + page, 0, rp, 40, base + 5 * page, 0) == 2
                assert C.string_at(rp, 40) == R.pack(2, 0, 0, 0, 0)
                calls += 3
    return calls


def linux_histories(fn, native_fcntl):
    syscall = C.CDLL(None, use_errno=True).syscall
    syscall.argtypes = (C.c_long, C.c_ulong, C.c_ulong, C.c_ulong)
    syscall.restype = C.c_long
    parent = runpy.run_path(str(ROOT / "tests/test_vfs_fd_fcntl.py"))
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    assert soft == resource.RLIM_INFINITY or soft >= 64
    a = os.memfd_create("hepta-table-a", os.MFD_CLOEXEC)
    b = os.memfd_create("hepta-table-b", os.MFD_CLOEXEC)
    assert max(a, b) < 48
    os.write(a, b"abcdefgh")
    os.write(b, b"ABCDEFGH")
    rows = [(0, 0, 0, 0)] * 64
    rows[a], rows[b] = (9, 101, 3, 0), (11, 202, 3, 0)
    sides = [(0, 0)] * 64
    sides[a], sides[b] = (9, 1), (11, 1)
    state = pack(rows, sides)
    live = set()
    counts = {"raw_calls": 0, "errno": 0, "closes": 0, "same_fd": 0,
              "replacements": 0, "shared_offset_checks": 0, "fcntl_reads": 0,
              "flag_changes": 0, "surviving_old_aliases": 0}
    records = []

    def assert_live_flags():
        for fd in sorted(live | {a, b}):
            generation, obj, mode, reserved = D.unpack_from(state, fd * 32)
            sidegen, flags = F.unpack_from(state, 32 * 64 + fd * 16)
            assert sidegen == generation and mode == 3 and reserved == 0
            assert flags == fcntl.fcntl(fd, fcntl.F_GETFD)
            reference = a if obj == 101 else b
            assert os.fstat(fd).st_ino == os.fstat(reference).st_ino
            status, reply, unchanged = parent["check"](
                native_fcntl, parent["Q"].pack(HIGH | fd, HIGH | 1, MAX, generation), state)
            assert status == 0 and parent["R"].unpack(reply) == (0, 0, flags, 0, 0) and unchanged == state
            counts["fcntl_reads"] += 1

    def both(nr, oldfd, newfd, flags):
        nonlocal state
        old, new = oldfd & MASK, newfd & MASK
        sourcegen = D.unpack_from(state, old * 32)[0] if old < 64 else 0
        targetgen = D.unpack_from(state, new * 32)[0] if new < 64 else 0
        status, reply, after = check(fn, Q.pack(nr, oldfd, newfd, flags, sourcegen, targetgen), state)
        assert status == 0
        _, err, value, _, _ = R.unpack(reply)
        C.set_errno(0)
        actual = syscall(nr, oldfd, newfd, flags)
        actual_errno = C.get_errno()
        assert (actual, actual_errno) == ((-1, -err & MAX) if err else (value, 0)), (
            nr, oldfd, newfd, flags, actual, actual_errno, R.unpack(reply))
        counts["raw_calls"] += 1
        counts["errno"] += bool(err)
        if not err:
            if nr & MASK == 3:
                assert old in live
                live.remove(old)
                counts["closes"] += 1
            elif old == new:
                counts["same_fd"] += 1
            else:
                counts["replacements"] += new in live
                live.add(new)
        state = after
        assert_live_flags()
        records.append([nr & MASK, "a" if old == a else "b" if old == b else old,
                        "a" if new == a else "b" if new == b else new, flags & MASK,
                        int(bool(nr & HIGH)), int(bool(oldfd & HIGH)), int(bool(newfd & HIGH)),
                        int(bool(flags & HIGH)), "a" if actual == a else "b" if actual == b else actual,
                        actual_errno])
        return actual

    def set_flags(fd, value):
        nonlocal state
        generation = D.unpack_from(state, fd * 32)[0]
        status, reply, state = parent["check"](
            native_fcntl, parent["Q"].pack(fd, 2, value, generation), state)
        assert status == 0 and parent["R"].unpack(reply) == (0, 0, 0, 0, 0)
        assert fcntl.fcntl(fd, fcntl.F_SETFD, value) == 0
        counts["flag_changes"] += 1
        assert_live_flags()

    try:
        for fd in range(48, 64):
            try:
                os.fstat(fd)
            except OSError as exc:
                assert exc.errno == errno.EBADF
            else:
                raise RuntimeError("Linux comparison descriptors are not private")
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard))
        # DUP2 same-fd leaves FD_CLOEXEC and all native bytes unchanged.
        both(33, a, a, MAX)
        both(HIGH | 33, HIGH | a, HIGH | a, MAX)
        for old, new, flags in ((a, a, 0), (MASK, MASK, 0), (MASK, 48, 1),
                                (a, 64, 1), (MASK, 64, 1), (a, 48, 1),
                                (a, 48, CLOEXEC | 1), (a, 64, 0), (MASK, 48, 0)):
            both(HIGH | 292, HIGH | old, HIGH | new, HIGH | flags)
        both(33, MASK, MASK, MAX)
        both(33, a, 64, MAX)
        both(HIGH | 3, HIGH | MASK, MAX, MAX)
        both(0x7FFFFFFF, MASK, MASK, MASK)
        for iteration in range(24):
            target = 48 + iteration % 8
            source = a if iteration % 2 else b
            op = 33 if iteration % 3 else 292
            flags = CLOEXEC if iteration % 2 else 0
            both(HIGH | op, HIGH | source, HIGH | target, HIGH | flags)
            set_flags(target, (iteration >> 1) & 1)
            before = state
            both(33, target, target, MAX)
            assert state == before
            other = b if source == a else a
            both(292, other, target, CLOEXEC)
            assert os.lseek(other, 2, os.SEEK_SET) == 2
            expected = b"CD" if other == b else b"cd"
            assert os.read(target, 2) == expected and os.lseek(other, 0, os.SEEK_CUR) == 4
            counts["shared_offset_checks"] += 1
            both(HIGH | 3, HIGH | target, MAX, MAX)
            both(3, target, target, 0)
            both(33, source, target, MAX)
        # Replacing one old alias leaves the other alias and old OFD usable.
        both(33, b, 62, 0)
        both(33, b, 63, 0)
        both(33, a, 62, 0)
        os.lseek(b, 0, os.SEEK_SET)
        assert os.read(63, 2) == b"AB"
        os.lseek(a, 0, os.SEEK_SET)
        assert os.read(62, 2) == b"ab"
        counts["surviving_old_aliases"] += 1
        for fd in sorted(live):
            both(3, fd, MAX, MAX)
        assert not live
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        for fd in live:
            os.close(fd)
        os.close(a)
        os.close(b)
    return counts, records


def main():
    compiler = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(compiler) == LOCK
    src = ROOT / "src/vfs_fd_table_ops.hepta"
    source = src.read_text()
    objects = {"table_ops": build(compiler, src, out / "table_ops.so")}
    fn = bind(out / "table_ops.so")
    counts = campaign(fn)
    protected = protected_edges(fn)
    objects["fcntl"] = build(compiler, ROOT / "src/vfs_fd_fcntl.hepta", out / "fcntl.so")
    linux_counts, records = linux_histories(fn, bind(out / "fcntl.so"))
    clean = pack([(3, 101, 3, 0), (7, 202, 3, 0), (9, 0, 0, 0)], [(3, 1), (7, 1), (9, 0)])
    stale_side = pack([(3, 101, 3, 0), (7, 202, 3, 0)], [(3, 1), (6, 0)])
    terminal = pack([(3, 101, 3, 0), (MAX - 1, 0, 0, 0)], [(3, 1), (MAX - 1, 0)])
    controls = [
        ("dup3-flags", "bool.and(dup3_flags_supported,dup3_flags_different)",
         "bool.and(dup3_flags_different,dup3_flags_different)", Q.pack(292, 0, 1, 1, 3, 7), clean),
        ("dup3-same", "compare.ne(dup3_flags_fd,dup3_flags_target)",
         "compare.eq(dup3_flags_fd,dup3_flags_fd)", Q.pack(292, 0, 0, 0, 3, 3), clean),
        ("dup3-errno", 'invalid_error:u64 = const() {"value":18446744073709551594}',
         'invalid_error:u64 = const() {"value":18446744073709551607}', Q.pack(292, MAX, MAX, 1, 0, 0), clean),
        ("source-generation", "compare.eq(source_identity_expected,source_identity_generation)",
         "compare.eq(source_identity_generation,source_identity_generation)", Q.pack(33, 0, 1, 0, HIGH | 3, 7), clean),
        ("target-generation", "compare.eq(target_identity_expected,target_identity_generation)",
         "compare.eq(target_identity_generation,target_identity_generation)", Q.pack(33, 0, 1, 0, 3, HIGH | 7), clean),
        ("target-sidecar", "compare.eq(target_sidecar_sidegen,target_sidecar_generation)",
         "compare.eq(target_sidecar_generation,target_sidecar_generation)", Q.pack(292, 0, 1, CLOEXEC, 3, 7), stale_side),
        ("close-flags", "call(commit_t,commit_flagoff,commit_flags)",
         "call(commit_t,commit_flagoff,commit_one)", Q.pack(3, 0, 0, 0, 3, 0), clean),
        ("sidecar-generation", "call(commit_t,commit_side,commit_next)",
         "call(commit_t,commit_side,commit_generation)", Q.pack(292, 0, 1, CLOEXEC, 3, 7), clean),
        ("duplicate-close-headroom", '{"value":18446744073709551614}', '{"value":18446744073709551615}',
         Q.pack(33, 0, 1, 0, 3, MAX - 1), terminal),
        ("same-fd-flags", "branch duplicate_same no_op(duplicate_r,duplicate_fd,duplicate_targetgen,duplicate_generation,duplicate_object)",
         "branch duplicate_never no_op(duplicate_r,duplicate_fd,duplicate_targetgen,duplicate_generation,duplicate_object)",
         Q.pack(33, 0, 0, 0, 3, 3), clean),
    ]
    for name, old, new, request, state in controls:
        assert source.count(old) == 1, name
        changed = source.replace(old, new)
        if name == "same-fd-flags":
            changed = changed.replace("branch duplicate_never", "duplicate_never:bool = compare.ne(duplicate_fd,duplicate_fd)\n  branch duplicate_never")
        mutant = out / (name + ".hepta")
        mutant.write_text(changed)
        objects[name] = build(compiler, mutant, out / (name + ".so"))
        try:
            check(bind(out / (name + ".so")), request, state)
        except AssertionError:
            pass
        else:
            raise AssertionError("undetected compiled control " + name)
    with src.open("rb") as inp, (out / "empty-path.o").open("wb") as dst:
        subprocess.run([str(compiler)], stdin=inp, stdout=dst, env={"PATH": ""}, check=True)
    assert (out / "empty-path.o").read_bytes() == (out / "table_ops.o").read_bytes()
    report = dict(native=counts, native_calls=sum(counts[k] for k in ("accepted", "errno", "malformed", "short")),
                  protected_calls=protected, linux=linux_counts, linux_records=records,
                  compiled_controls=len(controls), objects=objects, compiler=LOCK,
                  native_close_sidecar_clear=True, native_replacement_sidecar_reset=True,
                  empty_path_object_equal=True, exclusive_owner_required=True,
                  concurrent=False, guest_executed=False, full_linux_acceptance="HOLD")
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k not in ("objects", "linux_records")}, sort_keys=True))


if __name__ == "__main__":
    main()
