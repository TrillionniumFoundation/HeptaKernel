#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preflighted native CLOEXEC sweep and actual executable-image replacement."""
import ctypes as C
import errno
import fcntl
import json
import mmap
import os
from pathlib import Path
import random
import runpy
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
helpers = runpy.run_path(str(ROOT / "tests/test_vfs_ram_file.py"))
build, bind, sha = (helpers[k] for k in ("build", "bind", "sha"))
Q, H, RECORD, D, F = (struct.Struct(fmt) for fmt in ("<Q", "<3Q", "<3Q", "<4Q", "<2Q"))
MAX = (1 << 64) - 1
LOCK = "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
VERSION = Q.pack(1)


def pack(rows, sides):
    assert len(rows) == len(sides)
    return b"".join(D.pack(*r) for r in rows) + b"".join(F.pack(*s) for s in sides)


def unpack(state):
    n = len(state) // 48
    return list(D.iter_unpack(state[:32 * n])), list(F.iter_unpack(state[32 * n:]))


def oracle(request, state, cap):
    if cap < H.size:
        return 1, b"", state
    malformed = (2, H.pack(2, 0, 0), state)
    if request != VERSION or len(state) > 3072 or len(state) % 48:
        return malformed
    rows, sides = unpack(state)
    selected = []
    for fd, (generation, obj, mode, reserved) in enumerate(rows):
        if reserved or mode not in (0, 1, 2, 3) or bool(obj) != bool(mode):
            return malformed
        if not mode:
            continue
        sidegen, flags = sides[fd]
        if sidegen != generation or flags not in (0, 1):
            return malformed
        if flags:
            if generation == MAX:
                return 0, H.pack(0, -errno.EOVERFLOW & MAX, 0), state
            selected.append((fd, obj, generation + 1))
    required = H.size + RECORD.size * len(selected)
    if cap < required:
        return 1, b"", state
    for fd, _, generation in selected:
        rows[fd] = (generation, 0, 0, 0)
        sides[fd] = (generation, 0)
    return 0, H.pack(0, 0, len(selected)) + b"".join(RECORD.pack(*r) for r in selected), pack(rows, sides)


def guarded(data):
    return C.create_string_buffer(b"L" * 7 + data + b"R" * 13, len(data) + 20)


def check(fn, request, state, cap=1560):
    status, expected, after = oracle(request, state, cap)
    q, r, t = guarded(request), guarded(b"?" * cap), guarded(state)
    actual = fn(C.addressof(q) + 7, len(request), C.addressof(r) + 7, cap,
                C.addressof(t) + 7, len(state))
    assert (actual, q.raw, r.raw, t.raw) == (
        status, guarded(request).raw, guarded(expected + b"?" * (cap - len(expected))).raw,
        guarded(after).raw), (request.hex(), cap, state.hex(), actual, status, r.raw.hex(), expected.hex())
    return status, expected, after


def campaign(fn):
    counts = {"accepted": 0, "overflow": 0, "malformed": 0, "short": 0,
              "idempotent_repeats": 0, "late_refusals": 0}

    def run(state, cap=1560, request=VERSION, repeat=False):
        status, reply, after = check(fn, request, state, cap)
        key = "short" if status == 1 else "malformed" if status == 2 else (
            "overflow" if H.unpack_from(reply)[1] else "accepted")
        counts[key] += 1
        if repeat and key == "accepted":
            again, result, stable = check(fn, VERSION, after, 24)
            assert again == 0 and result == H.pack(0, 0, 0) and stable == after
            counts["idempotent_repeats"] += 1
        return status, reply, after

    rng = random.Random(0xEC10)
    for n in (0, 1, 2, 3, 17, 64):
        for pattern in range(8):
            rows = [(7 + i, 100 + i % 3, 1 + i % 3, 0) for i in range(n)]
            sides = [(row[0], int(bool((i + pattern) & 1)) if pattern < 6 else int(pattern == 7))
                     for i, row in enumerate(rows)]
            if pattern == 5:
                for i in range(0, n, 3):
                    rows[i] = (rows[i][0], 0, 0, 0)
                    sides[i] = (MAX, MAX)  # vacant sidecars are not admitted as live flags
            state = pack(rows, sides)
            selected = sum(row[2] != 0 and side[1] == 1 for row, side in zip(rows, sides))
            required = 24 + selected * 24
            for cap in sorted({0, 23, 24, max(24, required - 1), required, required + 1, 1560}):
                run(state, cap, repeat=True)
        for _ in range(120):
            rows, sides = [], []
            for i in range(n):
                generation = rng.choice((0, 1, rng.randrange(1024), MAX - 1, MAX))
                alive = rng.randrange(4) != 0
                rows.append((generation, 101 + i % 3 if alive else 0, rng.randrange(1, 4) if alive else 0, 0))
                sides.append((generation, rng.randrange(2)) if alive else (rng.getrandbits(64), rng.getrandbits(64)))
            run(pack(rows, sides), repeat=True)
    clean = pack([(3, 101, 3, 0), (7, 202, 3, 0)], [(3, 1), (7, 0)])
    for length in range(17):
        for cap in (0, 23, 24, 47, 48, 49):
            run(clean, cap, (VERSION + b"x" * 9)[:length])
    for version in (0, 2, MAX):
        run(clean, request=Q.pack(version))
    for length in (0, 1, 31, 32, 47, 48, 49, 95, 96, 97, 3071, 3072, 3073):
        run((clean + bytes(3073))[:length])
    # Every failure is at the final row, after one or more selected earlier rows.
    for n in (2, 17, 64):
        for failure in ("reserved", "bad-mode", "bad-object", "stale-tag", "unflagged-stale-tag", "flags", "overflow"):
            rows = [(3 + i, 101, 3, 0) for i in range(n)]
            sides = [(row[0], 1) for row in rows]
            gen = rows[-1][0]
            if failure == "reserved":
                rows[-1] = (gen, 101, 3, 1)
            elif failure == "bad-mode":
                rows[-1] = (gen, 101, 4, 0)
            elif failure == "bad-object":
                rows[-1] = (gen, 0, 3, 0)
            elif failure == "stale-tag":
                sides[-1] = (gen - 1, 1)
            elif failure == "unflagged-stale-tag":
                sides[-1] = (gen - 1, 0)
            elif failure == "flags":
                sides[-1] = (gen, 2)
            else:
                rows[-1], sides[-1] = (MAX, 101, 3, 0), (MAX, 1)
            state = pack(rows, sides)
            for cap in (24, 1560):
                status, reply, after = run(state, cap)
                assert after == state and (status == 2 or H.unpack_from(reply)[1] == -errno.EOVERFLOW & MAX)
                counts["late_refusals"] += 1
    # Persistent tables evolve only through genuine native SETFD and this sweep.
    return counts


def persistent(fn, native_fcntl):
    f = runpy.run_path(str(ROOT / "tests/test_vfs_fd_fcntl.py"))
    traces = steps = flags_set = 0
    for seed in range(8):
        rng = random.Random(0xC10E + seed)
        n = (3, 17, 64)[seed % 3]
        rows = [(i + 5, 101 + i % 2, 3, 0) for i in range(n)]
        state = pack(rows, [(r[0], 0) for r in rows])
        for _ in range(24):
            rows, _ = unpack(state)
            live = [i for i, row in enumerate(rows) if row[2]]
            for fd in rng.sample(live, min(len(live), 2)):
                status, reply, state = f["check"](
                    native_fcntl, f["Q"].pack(fd, 2, rng.randrange(2), rows[fd][0]), state)
                assert status == 0 and reply == f["R"].pack(0, 0, 0, 0, 0)
                flags_set += 1
            before = state
            required = 24 + sum(row[2] != 0 and side[1] == 1 for row, side in zip(*unpack(state))) * 24
            status, reply, unchanged = check(fn, VERSION, state, max(24, required - 1))
            assert unchanged == before
            if required > 24:
                assert status == 1 and reply == b""
            status, reply, state = check(fn, VERSION, state, required)
            assert status == 0 and H.unpack_from(reply)[1] == 0
            status, reply, after = check(fn, VERSION, state, 24)
            assert status == 0 and reply == H.pack(0, 0, 0) and after == state
            steps += 1
        traces += 1
    return {"traces": traces, "steps": steps, "native_flag_sets": flags_set}


def protected_edges(fn):
    protect = C.CDLL(None, use_errno=True).mprotect
    protect.argtypes = (C.c_void_p, C.c_size_t, C.c_int)
    protect.restype = C.c_int
    ps = mmap.PAGESIZE
    calls = 0
    for kind in ("all", "none", "late-tag", "late-overflow", "short-dynamic"):
        rows = [(3 + i, 101, 3, 0) for i in range(64)]
        sides = [(r[0], int(kind != "none")) for r in rows]
        if kind == "late-tag":
            sides[-1] = (65, 1)
        if kind == "late-overflow":
            rows[-1], sides[-1] = (MAX, 101, 3, 0), (MAX, 1)
        state = pack(rows, sides)
        cap = 1559 if kind == "short-dynamic" else 1560
        with mmap.mmap(-1, 6 * ps, prot=mmap.PROT_READ | mmap.PROT_WRITE) as mem:
            base = C.addressof(C.c_char.from_buffer(mem))
            qp, rp, sp = base + ps - 8, base + 3 * ps - cap, base + 5 * ps - len(state)
            C.memmove(qp, VERSION, 8)
            C.memmove(sp, state, len(state))
            C.memset(rp, 63, cap)
            assert protect(base, ps, mmap.PROT_READ) == 0
            for i in (1, 3, 5):
                assert protect(base + i * ps, ps, 0) == 0
            status, reply, after = oracle(VERSION, state, cap)
            assert fn(qp, 8, rp, cap, sp, len(state)) == status
            assert C.string_at(rp, cap) == reply + b"?" * (cap - len(reply))
            assert C.string_at(sp, len(state)) == after
            assert fn(base + ps, 0, base + 3 * ps, 0, base + 5 * ps, 0) == 1
            assert fn(base + ps, 0, rp, 24, base + 5 * ps, 0) == 2
            assert fn(qp, 8, rp, 24, base + 5 * ps, 0) == 0
            assert C.string_at(rp, 24) == H.pack(0, 0, 0)
            calls += 4
    return calls


EXEC_OBSERVER = r'''
import errno, fcntl, json, os, sys
plan = json.loads(sys.argv[1])
rows = []
survivors = []
for item in plan:
    fd, obj, flags = item
    try:
        value = fcntl.fcntl(fd, fcntl.F_GETFD)
    except OSError as exc:
        assert exc.errno == errno.EBADF
        rows.append([fd, obj, "closed"])
    else:
        assert value == 0
        rows.append([fd, obj, "open"])
        survivors.append((fd, obj))
reads = []
for fd, obj in survivors:
    reads.append([fd, obj, os.read(fd, 1).hex(), os.lseek(fd, 0, os.SEEK_CUR)])
print(json.dumps({"rows": rows, "reads": reads, "pid": os.getpid()}))
'''


def actual_exec(fn, out):
    observer = out / "exec_observer.py"
    observer.write_text(EXEC_OBSERVER)
    a = os.memfd_create("hepta-exec-a", os.MFD_CLOEXEC)
    b = os.memfd_create("hepta-exec-b", os.MFD_CLOEXEC)
    assert max(a, b) < 48
    data = {101: bytes(range(64)), 202: bytes(range(128, 192))}
    os.write(a, data[101])
    os.write(b, data[202])
    owned = set()
    observations = []
    counts = {"execs": 0, "closed_descriptors": 0, "survivors": 0,
              "shared_cursor_reads": 0, "parent_cursor_checks": 0}
    try:
        for fd in range(48, 64):
            try:
                os.fstat(fd)
            except OSError as exc:
                assert exc.errno == errno.EBADF
            else:
                raise RuntimeError("exec-comparison descriptors are not private")
        for iteration in range(8):
            rows, sides = [(0, 0, 0, 0)] * 64, [(0, 0)] * 64
            plan = []
            for index, fd in enumerate(range(48, 64)):
                obj = 101 if index % 2 == 0 else 202
                flags = (index // 2 + iteration) % 2
                source = a if obj == 101 else b
                assert os.dup2(source, fd, inheritable=flags == 0) == fd
                owned.add(fd)
                generation = 5 + index + iteration
                rows[fd], sides[fd] = (generation, obj, 3, 0), (generation, flags)
                plan.append([fd, obj, flags])
            offsets = {101: iteration % 5, 202: 5 + iteration % 5}
            os.lseek(a, offsets[101], os.SEEK_SET)
            os.lseek(b, offsets[202], os.SEEK_SET)
            state = pack(rows, sides)
            status, reply, after = check(fn, VERSION, state, 24 + 8 * 24)
            assert status == 0 and H.unpack_from(reply) == (0, 0, 8)
            records = list(RECORD.iter_unpack(reply[24:]))
            assert records == [(fd, obj, rows[fd][0] + 1) for fd, obj, flags in plan if flags]
            # Popen executes a new Python image. close_fds=False preserves the
            # owned descriptors until the kernel itself applies FD_CLOEXEC.
            result = subprocess.run([sys.executable, "-I", "-S", "-B", str(observer), json.dumps(plan)],
                                    close_fds=False, capture_output=True, text=True, check=True)
            observed = json.loads(result.stdout)
            assert observed["pid"] != os.getpid()
            assert observed["rows"] == [[fd, obj, "closed" if flags else "open"] for fd, obj, flags in plan]
            remaining = {fd for fd, _, flags in plan if not flags}
            native_rows, native_sides = unpack(after)
            assert {fd for fd in range(48, 64) if native_rows[fd][2]} == remaining
            for fd, obj, value, cursor in observed["reads"]:
                assert fd in remaining and value == data[obj][offsets[obj]:offsets[obj] + 1].hex()
                offsets[obj] += 1
                assert cursor == offsets[obj]
            assert os.lseek(a, 0, os.SEEK_CUR) == offsets[101]
            assert os.lseek(b, 0, os.SEEK_CUR) == offsets[202]
            for fd, _, flags in plan:
                # Parent descriptors remain open: only the executed child was swept.
                assert fcntl.fcntl(fd, fcntl.F_GETFD) == flags
            status, again, stable = check(fn, VERSION, after, 24)
            assert status == 0 and again == H.pack(0, 0, 0) and stable == after
            observations.append({"rows": observed["rows"], "reads": observed["reads"],
                                 "records": records, "parent_offsets": offsets})
            counts["execs"] += 1
            counts["closed_descriptors"] += 8
            counts["survivors"] += 8
            counts["shared_cursor_reads"] += len(observed["reads"])
            counts["parent_cursor_checks"] += 2
        return counts, observations, sha(observer)
    finally:
        for fd in owned:
            os.close(fd)
        os.close(a)
        os.close(b)


def main():
    compiler = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(compiler) == LOCK
    src = ROOT / "src/vfs_fd_exec_close.hepta"
    source = src.read_text()
    objects = {"exec_close": build(compiler, src, out / "exec_close.so")}
    fn = bind(out / "exec_close.so")
    counts = campaign(fn)
    protected = protected_edges(fn)
    objects["fcntl"] = build(compiler, ROOT / "src/vfs_fd_fcntl.hepta", out / "fcntl.so")
    traces = persistent(fn, bind(out / "fcntl.so"))
    linux, observations, observer = actual_exec(fn, out)
    clean = pack([(3, 101, 3, 0), (7, 101, 3, 0)], [(3, 1), (7, 0)])
    late = pack([(3, 101, 3, 0), (7, 202, 3, 1)], [(3, 1), (7, 1)])
    stale = pack([(3, 101, 3, 0), (7, 202, 3, 0)], [(3, 1), (6, 1)])
    terminal = pack([(3, 101, 3, 0), (MAX, 202, 3, 0)], [(3, 1), (MAX, 1)])
    controls = [
        ("wrong-flag", "compare.eq(commit_inspect_flags,commit_inspect_one)",
         "compare.ne(commit_inspect_flags,commit_inspect_one)", clean, 1560),
        ("skip-close", "bool.and(commit_inspect_live,commit_inspect_chosen)",
         "compare.ne(commit_inspect_index,commit_inspect_index)", clean, 1560),
        ("stale-tag", "compare.eq(sidecar_sidegen,sidecar_generation)",
         "compare.eq(sidecar_generation,sidecar_generation)", stale, 1560),
        ("overflow", "compare.lt(headroom_generation,headroom_max)",
         "compare.le(headroom_generation,headroom_max)", terminal, 1560),
        ("capacity", "compare.ge(capacity_actual,capacity_required)",
         "compare.gt(capacity_actual,capacity_required)", clean, 48),
        ("release-object", "call(commit_r,commit_objectoff,commit_object)",
         "call(commit_r,commit_objectoff,commit_index)", clean, 1560),
        ("tag-increment", "call(commit_t,commit_side,commit_next)",
         "call(commit_t,commit_side,commit_generation)", clean, 1560),
        ("early-store", "jump advance(count_selected_r,count_selected_t,count_selected_n,count_selected_index,count_selected_count)",
         "early_offset:usize = const() {\"value\":0}\n  early_zero:u64 = const() {\"value\":0}\n  early_write:u32 = call(count_selected_t,early_offset,early_zero) {\"function\":\"write_u64\"}\n  jump advance(count_selected_r,count_selected_t,count_selected_n,count_selected_index,count_selected_count)", late, 1560),
    ]
    for name, old, new, state, cap in controls:
        assert source.count(old) == 1, name
        mutant = out / (name + ".hepta")
        mutant.write_text(source.replace(old, new))
        objects[name] = build(compiler, mutant, out / (name + ".so"))
        try:
            check(bind(out / (name + ".so")), VERSION, state, cap)
        except AssertionError:
            pass
        else:
            raise AssertionError("undetected compiled control " + name)
    with src.open("rb") as inp, (out / "empty-path.o").open("wb") as dst:
        subprocess.run([str(compiler)], stdin=inp, stdout=dst, env={"PATH": ""}, check=True)
    assert (out / "empty-path.o").read_bytes() == (out / "exec_close.o").read_bytes()
    report = dict(native=counts, native_calls=sum(counts[k] for k in ("accepted", "overflow", "malformed", "short")),
                  protected_calls=protected, persistent=traces, linux=linux, exec_observer_sha256=observer,
                  linux_observations=observations, compiled_controls=len(controls), objects=objects, compiler=LOCK,
                  empty_path_object_equal=True, two_phase_preflight=True, release_records=True,
                  ofd_reclamation=False, exclusive_owner_required=True, concurrent=False,
                  guest_execve=False, full_linux_acceptance="HOLD")
    (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k not in ("objects", "linux_observations")}, sort_keys=True))


if __name__ == "__main__":
    main()
