#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Coordinated native descriptor/flag fcntl operations and real Linux histories."""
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
Q = struct.Struct("<4Q")
R = struct.Struct("<5Q")
D = struct.Struct("<4Q")
F = struct.Struct("<2Q")
MAX = (1 << 64) - 1
MASK32 = (1 << 32) - 1
HIGH = 0xA5C31F4800000000
LOCK = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"


def pack(rows, flags):
    assert len(rows) == len(flags)
    return b"".join(D.pack(*r) for r in rows) + b"".join(F.pack(*f) for f in flags)


def error(code):
    return R.pack(0, -code & MAX, 0, 0, 0)


def valid(row):
    _, obj, mode, reserved = row
    return mode in (0, 1, 2, 3) and bool(mode) == bool(obj) and reserved == 0


def oracle(request, state, cap):
    """Independent tuple model; no native code or branch predicates imported."""
    if cap < R.size:
        return 1, b"", state
    malformed = (2, R.pack(2, 0, 0, 0, 0), state)
    if len(request) != Q.size or len(state) > 64 * 48 or len(state) % 48:
        return malformed
    n = len(state) // 48
    rows = list(D.iter_unpack(state[:32 * n]))
    flags = list(F.iter_unpack(state[32 * n:]))
    fd, command, arg, expected = Q.unpack(request)
    fd, command, arg = fd & MASK32, command & MASK32, arg & MASK32
    if fd >= n:
        return 0, error(errno.EBADF), state
    generation, obj, mode, _ = rows[fd]
    if not valid(rows[fd]):
        return malformed
    if not mode or generation != expected:
        return 0, error(errno.EBADF), state
    if command not in (0, 1, 2, 1030):
        return 0, error(errno.EINVAL), state
    if flags[fd][0] != generation or flags[fd][1] not in (0, 1):
        return malformed
    if command == 1:
        return 0, R.pack(0, 0, flags[fd][1], 0, 0), state
    if command == 2:
        flags[fd] = (generation, arg & 1)
        return 0, R.pack(0, 0, 0, 0, 0), pack(rows, flags)
    if arg >= n:
        return 0, error(errno.EINVAL), state
    for index in range(arg, n):
        row = rows[index]
        if not valid(row):
            return malformed
        if row[2]:
            continue
        if row[0] >= MAX - 1:
            return 0, error(errno.EOVERFLOW), state
        rows[index] = (row[0] + 1, obj, mode, 0)
        flags[index] = (row[0] + 1, int(command == 1030))
        return 0, R.pack(0, 0, index, row[0] + 1, obj), pack(rows, flags)
    return 0, error(errno.EMFILE), state


def guarded(data):
    return C.create_string_buffer(b"L" * 5 + data + b"R" * 11, len(data) + 16)


def check(fn, request, state, cap=40):
    status, expected, after = oracle(request, state, cap)
    q, r, s = guarded(request), guarded(b"?" * cap), guarded(state)
    actual = fn(C.addressof(q) + 5, len(request), C.addressof(r) + 5, cap,
                C.addressof(s) + 5, len(state))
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

    rng = random.Random(0xFC0172)
    for n in (0, 1, 2, 3, 17, 64):
        for _ in range(120):
            rows = [(rng.randrange(64), 0, 0, 0) if rng.randrange(3) == 0 else
                    (rng.randrange(64), 100 + i, 1 + rng.randrange(3), 0)
                    for i in range(n)]
            sidecars = [(row[0], rng.randrange(2)) if row[2] else
                        (rng.getrandbits(64), rng.getrandbits(64)) for row in rows]
            fd = rng.randrange(n + 1)
            g = rows[fd][0] if fd < n else 0
            state = pack(rows, sidecars)
            for cmd in (0, 1, 2, 1030, 3, 0xFFFFFFFF):
                for arg in (0, max(n - 1, 0), n, 0xFFFFFFFF, rng.getrandbits(64)):
                    run(Q.pack(HIGH | fd, HIGH | cmd, arg, g), state)
                    run(Q.pack(fd, cmd, HIGH | (arg & MASK32), HIGH | g), state)

    live = pack([(3, 101, 3, 0), (7, 0, 0, 0), (9, 101, 2, 0)],
                [(3, 1), (6, MAX), (9, 0)])
    for length in range(49):
        for cap in (0, 39, 40, 41):
            run((Q.pack(0, 1030, 1, 3) + b"x" * 17)[:length], live, cap)
    for length in (0, 1, 31, 32, 47, 48, 49, 95, 96, 97, 3071, 3072, 3073):
        run(Q.pack(0, 1030, 1, 3), (live + bytes(3073))[:length])
    for command in (0, 1, 2, 1030, 3):
        for generation in (0, 1, MAX - 2, MAX - 1, MAX):
            for dest in (0, MAX - 2, MAX - 1, MAX):
                state = pack([(generation, 101, 3, 0), (dest, 0, 0, 0)],
                             [(generation, 1), (MAX, MAX)])
                for expected in (generation, generation ^ HIGH):
                    run(Q.pack(0, command, 1, expected), state)
    for changed in ((3, 0, 3, 0), (3, 101, 0, 0), (3, 101, 4, 0), (3, 101, 3, 1)):
        for fd in (0, 1):
            rows = [(3, 101, 3, 0), (7, 0, 0, 0), (8, 0, 0, 0)]
            rows[fd] = changed
            for command in (0, 1, 2, 1030, 3):
                run(Q.pack(0, command, 1, 3), pack(rows, [(3, 1), (7, 0), (8, 0)]))
    for side in ((2, 0), (3, 2), (3, MAX), (HIGH | 3, 0)):
        for command in (0, 1, 2, 1030, 3):
            run(Q.pack(0, command, 1, 3), pack([(3, 101, 3, 0), (0, 0, 0, 0)], [side, (0, 0)]))
    return counts


def protected_edges(fn):
    protect = C.CDLL(None, use_errno=True).mprotect
    protect.argtypes = (C.c_void_p, C.c_size_t, C.c_int)
    protect.restype = C.c_int
    page = mmap.PAGESIZE
    calls = 0
    for command in (0, 1, 2, 1030):
        for stale in (False, True):
            source = 62 if command in (0, 1030) else 63
            rows = [(0, 0, 0, 0)] * 64
            rows[source] = (3, 101, 3, 0)
            sides = [(MAX, MAX)] * 64
            sides[source] = (2 if stale else 3, 1)
            state = pack(rows, sides)
            request = Q.pack(HIGH | source, HIGH | command, HIGH | 63, 3)
            with mmap.mmap(-1, 6 * page, prot=mmap.PROT_READ | mmap.PROT_WRITE) as m:
                base = C.addressof(C.c_char.from_buffer(m))
                qp, rp, sp = base + page - 32, base + 3 * page - 40, base + 5 * page - len(state)
                C.memmove(qp, request, len(request))
                C.memmove(sp, state, len(state))
                assert protect(base, page, mmap.PROT_READ) == 0
                for i in (1, 3, 5):
                    assert protect(base + i * page, page, 0) == 0
                status, reply, after = oracle(request, state, 40)
                assert fn(qp, 32, rp, 40, sp, len(state)) == status
                assert C.string_at(rp, 40) == reply and C.string_at(sp, len(state)) == after
                assert fn(base + page, 0, base + 3 * page, 0, base + 5 * page, 0) == 1
                assert fn(base + page, 0, rp, 40, base + 5 * page, 0) == 2
                assert C.string_at(rp, 40) == R.pack(2, 0, 0, 0, 0)
                calls += 3
    return calls


def close_native(close, state, fd, generation):
    """Use inherited native close on the descriptor prefix; preserve stale flags."""
    n = len(state) // 48
    prefix = state[:32 * n]
    q, r, table = guarded(R.pack(fd, generation, 1, 0, 0)), guarded(b"?" * 40), guarded(prefix)
    status = close(C.addressof(q) + 5, 40, C.addressof(r) + 5, 40,
                   C.addressof(table) + 5, len(prefix))
    expected = bytearray(prefix)
    D.pack_into(expected, fd * 32, generation + 1, 0, 0, 0)
    assert status == 0 and r.raw == guarded(R.pack(0, 0, 0, generation + 1, 0)).raw
    assert q.raw == guarded(R.pack(fd, generation, 1, 0, 0)).raw
    assert table.raw == guarded(expected).raw
    return bytes(expected) + state[32 * n:]


def linux_histories(fn, close):
    """Real raw syscall 72, same numeric slots, real flag independence and reuse."""
    syscall = C.CDLL(None, use_errno=True).syscall
    syscall.restype = C.c_long
    syscall.argtypes = (C.c_long, C.c_ulong, C.c_ulong, C.c_ulong)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    assert soft == resource.RLIM_INFINITY or soft >= 64
    source = os.memfd_create("hepta-fcntl-combined", os.MFD_CLOEXEC)
    assert source < 48
    os.write(source, b"abcdefgh")
    live = set()
    records = []
    rows = [(0, 0, 0, 0)] * 64
    rows[source] = (9, 101, 3, 0)
    sides = [(0, 0)] * 64
    sides[source] = (9, 1)
    state = pack(rows, sides)
    counts = {"calls": 0, "closes": 0, "reuses": 0, "shared_cursor": 0, "errno": 0}

    def both(rawfd, cmd, arg, generation=None):
        nonlocal state
        fd = rawfd & MASK32
        expected = D.unpack_from(state, fd * 32)[0] if fd < 64 else 0
        if generation is not None:
            expected = generation
        status, reply, after = check(fn, Q.pack(rawfd, cmd, arg, expected), state)
        assert status == 0
        _, err, value, newgen, obj = R.unpack(reply)
        C.set_errno(0)
        actual = syscall(72, rawfd, cmd, arg)
        actual_errno = C.get_errno()
        assert (actual, actual_errno) == ((-1, -err & MAX) if err else (value, 0)), (
            rawfd, cmd, arg, actual, actual_errno, R.unpack(reply))
        counts["calls"] += 1
        counts["errno"] += bool(err)
        if not err and (cmd & MASK32) in (0, 1030):
            assert obj == 101 and newgen == D.unpack_from(state, value * 32)[0] + 1
            live.add(actual)
        state = after
        for real in sorted(live | {source}):
            sidegen, nativeflags = F.unpack_from(state, 32 * 64 + real * 16)
            generation2 = D.unpack_from(state, real * 32)[0]
            assert sidegen == generation2
            assert nativeflags == fcntl.fcntl(real, fcntl.F_GETFD)
        records.append(["source" if fd == source else fd, cmd & MASK32, arg & MASK32,
                        int(bool(rawfd & HIGH)), int(bool(cmd & HIGH)), int(bool(arg & HIGH)),
                        actual if actual < 0 else ("source" if actual == source else actual), actual_errno])
        return actual, newgen

    try:
        for fd in range(48, 64):
            try:
                os.fstat(fd)
            except OSError as exc:
                assert exc.errno == errno.EBADF
            else:
                raise RuntimeError("Linux comparison slots are not private")
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard))
        both(source, 1, 0)
        for arg in (0, 1, 2, 3, 0xFFFFFFFF, HIGH | 0, HIGH | 1):
            both(HIGH | source, HIGH | 2, arg)
            both(source, HIGH | 1, MAX)
        for iteration in range(8):
            command = 0 if iteration % 2 == 0 else 1030
            alias, generation = both(HIGH | source, HIGH | command, HIGH | 48)
            assert alias == 48
            both(alias, 1, 0)
            both(HIGH | alias, HIGH | 2, HIGH | (iteration & 1))
            both(source, 1, 0)
            assert os.lseek(source, 2, os.SEEK_SET) == 2
            assert os.read(alias, 2) == b"cd" and os.lseek(source, 0, os.SEEK_CUR) == 4
            counts["shared_cursor"] += 1
            os.close(alias)
            live.remove(alias)
            state = close_native(close, state, alias, generation)
            counts["closes"] += 1
            # Old source identity is refused after close, without touching the stale sidecar.
            status, old, unchanged = check(fn, Q.pack(alias, 1, 0, generation), state)
            assert status == 0 and old == error(errno.EBADF) and unchanged == state
            reused, newgen = both(source, 1030 if command == 0 else 0, 48)
            assert reused == alias and newgen == generation + 2
            counts["reuses"] += 1
            both(HIGH | reused, HIGH | 1, MAX)
            os.close(reused)
            live.remove(reused)
            state = close_native(close, state, reused, newgen)
            counts["closes"] += 1
        for i in range(16):
            alias, _ = both(source, 1030 if i % 2 else 0, 48)
            assert alias == 48 + i
        for command, arg in ((0, 48), (1030, 48), (0, 64), (1030, 0xFFFFFFFF),
                             (0, 0x80000000), (0x7FFFFFFF, 0)):
            both(HIGH | source, HIGH | command, HIGH | arg)
        for command in (0, 1, 2, 1030, 0x7FFFFFFF):
            both(HIGH | MASK32, HIGH | command, HIGH | MASK32)
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        for fd in live:
            os.close(fd)
        os.close(source)
    return counts, records


def lifecycle_terminal(fn, close):
    state = pack([(3, 101, 3, 0), (MAX - 2, 0, 0, 0)], [(3, 1), (17, MAX)])
    _, reply, state = check(fn, Q.pack(0, 1030, 1, 3), state)
    assert R.unpack(reply) == (0, 0, 1, MAX - 1, 101)
    _, flags, _ = check(fn, Q.pack(1, 1, 0, MAX - 1), state)
    assert R.unpack(flags) == (0, 0, 1, 0, 0)
    state = close_native(close, state, 1, MAX - 1)
    _, reply, after = check(fn, Q.pack(0, 0, 1, 3), state)
    assert reply == error(errno.EOVERFLOW) and state == after
    return 1


def main():
    compiler = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(compiler) == LOCK
    src = ROOT / "src/vfs_fd_fcntl.hepta"
    source = src.read_text()
    objects = {"fcntl": build(compiler, src, out / "fcntl.so")}
    fn = bind(out / "fcntl.so")
    counts = campaign(fn)
    protected = protected_edges(fn)
    objects["lifecycle"] = build(compiler, ROOT / "src/vfs_fd_lifecycle.hepta", out / "lifecycle.so")
    close = bind(out / "lifecycle.so")
    linux_counts, records = linux_histories(fn, close)
    terminals = lifecycle_terminal(fn, close)
    clean = pack([(3, 101, 3, 0), (7, 0, 0, 0), (9, 0, 0, 0)],
                 [(3, 1), (2, MAX), (8, MAX)])
    stale = pack([(3, 101, 3, 0), (7, 0, 0, 0)], [(2, 0), (5, 1)])
    terminal = pack([(3, 101, 3, 0), (MAX - 1, 0, 0, 0)], [(3, 1), (0, 0)])
    controls = [
        ("clear-cloexec", "select(duplicate_isclo,duplicate_one,duplicate_zero)",
         "select(duplicate_isclo,duplicate_zero,duplicate_zero)", Q.pack(0, 1030, 1, 3), clean),
        ("retain-flags", "call(commit_kt,commit_flagoff,commit_kflags)",
         "call(commit_kt,commit_flagoff,commit_one)", Q.pack(0, 0, 1, 3), clean),
        ("stale-sidecar-tag", "call(commit_kt,commit_side,commit_next)",
         "call(commit_kt,commit_side,commit_kv)", Q.pack(0, 1030, 1, 3), clean),
        ("source-sidecar", "compare.eq(sidecar_sidegen,sidecar_fg)",
         "compare.eq(sidecar_fg,sidecar_fg)", Q.pack(0, 1030, 1, 3), stale),
        ("set-mask", "bit.and(set_flags_wa,set_flags_mask)",
         "bit.or(set_flags_wa,set_flags_mask)", Q.pack(0, 2, 2, 3), clean),
        ("lowest-slot", "jump scan(advance_nr3,advance_nt3,advance_no2,advance_nm2,advance_nexti,advance_nn2,advance_nflags)",
         "jump scan(advance_nr3,advance_nt3,advance_no2,advance_nm2,advance_nn2,advance_nn2,advance_nflags)",
         Q.pack(0, 1030, 0, 3), clean),
        ("fd-error-order", "branch decode_covered source(decode_dr,decode_dt,decode_fd,decode_cmd,decode_arg,decode_generation,decode_dn) bad(decode_dr)",
         "branch decode_covered source(decode_dr,decode_dt,decode_fd,decode_cmd,decode_arg,decode_generation,decode_dn) invalid(decode_dr)",
         Q.pack(MAX, 0x7FFFFFFF, 0, 3), clean),
        ("full-generation", "compare.eq(source_identity_ag,source_identity_live)",
         "compare.eq(source_identity_live,source_identity_live)", Q.pack(0, 1, 0, HIGH | 3), clean),
        ("close-headroom", '{"value":18446744073709551614}', '{"value":18446744073709551615}',
         Q.pack(0, 1030, 1, 3), terminal),
    ]
    for name, old, new, request, state in controls:
        assert source.count(old) == 1, (name, old)
        mutant = out / (name + ".hepta")
        mutant.write_text(source.replace(old, new))
        objects[name] = build(compiler, mutant, out / (name + ".so"))
        try:
            check(bind(out / (name + ".so")), request, state)
        except AssertionError:
            pass
        else:
            raise AssertionError("undetected compiled control " + name)
    # The independent rebuild runs the same pinned HIA machine code with no PATH.
    with src.open("rb") as inp, (out / "empty-path.o").open("wb") as dst:
        subprocess.run([str(compiler)], stdin=inp, stdout=dst, env={"PATH": ""}, check=True)
    assert (out / "empty-path.o").read_bytes() == (out / "fcntl.o").read_bytes()
    report = dict(native=counts, native_calls=sum(counts.values()), protected_calls=protected,
                  linux=linux_counts, linux_records=records, terminal_histories=terminals,
                  compiled_controls=len(controls), objects=objects, compiler=LOCK,
                  native_sidecar_reinitialization=True, empty_path_object_equal=True,
                  exclusive_owner_required=True, concurrent=False, guest_executed=False,
                  full_linux_acceptance="HOLD")
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k not in ("objects", "linux_records")}, sort_keys=True))


if __name__ == "__main__":
    main()
