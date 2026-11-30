#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare native eventfd2 admission and its initial state to x86-64 Linux."""
import ctypes
import errno
import fcntl
import itertools
import json
import os
from pathlib import Path
import platform
import select
import struct
import runpy
import sys

counter_fixture = runpy.run_path(str(Path(__file__).with_name("test_eventfd_counter.py")))
REQUEST, REPLY, STATE, build, digest, native, require, ROOT = (
    counter_fixture[k] for k in ("REQUEST", "REPLY", "STATE", "build", "digest",
                                 "native", "require", "ROOT")
)

IN = struct.Struct("<QQ")
SEMA = 1
NB = 2048
CLO = 524288
ALL = SEMA | NB | CLO
U32 = (1 << 32) - 1
FILL = STATE.pack(23, 42)


def expect(q, state, capacity):
    if capacity < 24:
        return 1, b"", state
    bad = (errno.EINVAL, REPLY.pack(errno.EINVAL, 0, 0), state)
    if len(q) != 16 or len(state) != 16:
        return bad
    count, flags = IN.unpack(q)
    count &= U32
    flags &= U32
    if flags & ~ALL:
        return bad
    return 0, REPLY.pack(0, flags & NB, int(bool(flags & CLO))), STATE.pack(count, flags & SEMA)


def host(fn, counter):
    require(sys.platform == "linux" and platform.machine() == "x86_64", "x86-64 Linux required")
    libc = ctypes.CDLL(None, use_errno=True)
    raw = libc.syscall
    raw.restype = ctypes.c_long
    calls = 0
    transitions = 0
    failures = 0
    high_aliases = 0
    counts = (0, 1, 2, U32, 1 << 32, (1 << 32) + 7, (1 << 64) - 1)
    for count, combo, extra in itertools.product(counts, range(8), (0, 2, 1 << 31, 1 << 32, 1 << 63)):
        flags = (SEMA if combo & 1 else 0) | (NB if combo & 2 else 0) | (CLO if combo & 4 else 0) | extra
        req = IN.pack(count, flags)
        result = native(fn, req, FILL)
        require(result == expect(req, FILL, 24), (count, flags, result))
        got, reply, state = result
        fd = raw(ctypes.c_long(290), ctypes.c_uint64(count), ctypes.c_uint64(flags))
        calls += 1
        if fd == -1:
            failures += 1
            require(ctypes.get_errno() == got == errno.EINVAL, (count, flags, got))
            continue
        try:
            high_aliases += extra > U32 or count > U32
            require(got == 0, (count, flags, got))
            oflags = fcntl.fcntl(fd, fcntl.F_GETFL)
            dflags = fcntl.fcntl(fd, fcntl.F_GETFD)
            require(oflags & os.O_ACCMODE == os.O_RDWR, oflags)
            require((oflags & os.O_NONBLOCK, dflags) == REPLY.unpack(reply)[1:], (count, flags))
            poller = select.poll()
            poller.register(fd, select.POLLIN | select.POLLOUT)
            prc, preadiness, unchanged = native(counter, REQUEST.pack(2, 0, 0), state)
            ready = sum(mask for _, mask in poller.poll(0))
            require((prc, preadiness, unchanged) == (0, REPLY.pack(0, 0, ready), state), (count, flags))
            transitions += 1
            if ready & select.POLLIN:
                expected = os.eventfd_read(fd)
                nr, rr, next_state = native(counter, REQUEST.pack(0, 8, 0), state)
                after = sum(mask for _, mask in poller.poll(0))
                require((nr, rr) == (0, REPLY.pack(0, expected, after)), (count, flags, expected))
                require(STATE.unpack(next_state)[0] == (count & U32) - expected, (count, flags))
                transitions += 1
        finally:
            os.close(fd)
    require((calls, failures) == (280, 112) and high_aliases and transitions, "missing host outcomes")
    return {"live_raw_eventfd2_calls": calls, "live_invalid_flag_calls": failures,
            "live_success_high_word_aliases": high_aliases,
            "native_counter_calls_after_setup": transitions}


def main():
    compiler, out = (Path(x).resolve() for x in sys.argv[1:])
    out.mkdir(parents=True)
    require(digest(compiler) == "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54",
            "unexpected HIA compiler")
    source = ROOT / "src/eventfd2_admit.hepta"
    fn, identity = build(compiler, source, out / "admit.so")
    counter, counter_id = build(compiler, ROOT / "src/eventfd_counter.hepta", out / "counter.so")
    shape_calls = 0
    for qn, sn, cap in itertools.product(range(25), range(25), (0, 23, 24, 37)):
        q = (IN.pack(7, ALL) + bytes(8))[:qn]
        state = (FILL + bytes(8))[:sn]
        require(native(fn, q, state, cap) == expect(q, state, cap), (qn, sn, cap))
        shape_calls += 1
    evidence = host(fn, counter)
    data = source.read_text()
    variants = (
        ("accept_unknown", "compare.eq(flags,known)", "compare.eq(flags,flags)", 7, 2),
        ("clear_semaphore", "bit.and(iflags,i1)", "bit.and(iflags,iz)", 7, SEMA),
        ("clear_nonblock", "bit.and(iflags,inb)", "bit.and(iflags,iz)", 7, NB),
        ("clear_cloexec", "bit.and(iflags,ix)", "bit.and(iflags,iz)", 7, CLO),
        ("clear_seed", 'call(ist,i0,cw) {"function":"write_u64"}',
         'call(ist,i0,sw) {"function":"write_u64"}', 7, 0),
    )
    negatives = {}
    for name, before, after, count, flags in variants:
        require(data.count(before) == 1, name)
        changed = out / (name + ".hepta")
        changed.write_text(data.replace(before, after))
        bad, info = build(compiler, changed, out / (name + ".so"))
        q = IN.pack(count, flags)
        require(native(bad, q, FILL) != expect(q, FILL, 24), name)
        negatives[name] = info
    report = {"compiler": digest(compiler), "admission_object": identity, "counter_object": counter_id,
              "bounded_native_shapes": shape_calls, "guest_syscall_installation": "HOLD",
              "negative_controls": negatives, **evidence}
    result = json.dumps(report, indent=2, sort_keys=True) + "\n"
    (out / "report.json").write_text(result)
    print(result, end="")


if __name__ == "__main__":
    main()
