#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise one native EPOLLET/EPOLLIN slot with native and Linux eventfd."""
import ctypes
import errno
import itertools
import json
import os
from pathlib import Path
import random
import runpy
import select
import struct
import sys

C = runpy.run_path(str(Path(__file__).with_name("test_eventfd_counter.py")))
REQUEST, REPLY, STATE, native, build, digest, require = (
    C[k] for k in ("REQUEST", "REPLY", "STATE", "native", "build", "digest", "require")
)
ROOT = Path(__file__).resolve().parents[1]
WIRE = struct.Struct("<QQ")
ADD, MOD, DEL, NOTIFY, TAKE, READ = range(6)
IN = select.EPOLLIN
MAX = 2**64 - 2


def slot(fn, request, state, capacity=16):
    pad = b"\xAC"
    q = pad * 3 + request + pad * 8
    s = pad * 7 + state + pad * 5
    src = ctypes.create_string_buffer(q, len(q))
    out = ctypes.create_string_buffer(pad * (capacity + 14), capacity + 14)
    live = ctypes.create_string_buffer(s, len(s))
    rc = fn(ctypes.addressof(src)+3, len(request), ctypes.addressof(out)+5,
            capacity, ctypes.addressof(live)+7, len(state))
    n = 16 if capacity >= 16 else 0
    require(src.raw == q and live.raw[:7] == s[:7] and live.raw[-5:] == s[-5:],
            "input or state guards changed")
    require(out.raw[:5] == pad * 5 and out.raw[5+n:] == pad * (capacity + 9 - n),
            "output guards changed")
    return rc, out.raw[5:5+n], live.raw[7:-5]


def model(q, s, cap):
    if cap < 16:
        return 1, b"", s
    def failure(err):
        return err, WIRE.pack(err, 0), s
    if len(q) != 16 or len(s) != 16:
        return failure(errno.EINVAL)
    op, rd = WIRE.unpack(q)
    reg, queued = WIRE.unpack(s)
    if op > TAKE or rd > 1 or reg > 1 or queued > reg:
        return failure(errno.EINVAL)
    if op == ADD and reg:
        return failure(errno.EEXIST)
    if op in (MOD, DEL) and not reg:
        return failure(errno.ENOENT)
    use = 0
    if op == ADD:
        reg, queued = 1, rd
    elif op == MOD:
        queued |= rd
    elif op == DEL:
        reg, queued = 0, 0
    elif op == NOTIFY:
        queued = reg
    else:
        use, queued = queued & rd, 0
    return 0, WIRE.pack(0, use), WIRE.pack(reg, queued)


def checked(fn, q, s, cap=16):
    out = slot(fn, q, s, cap)
    require(out == model(q, s, cap), (q.hex(), s.hex(), cap, out))
    return out


def host_campaign(edge, counter):
    # The sequence distinguishes notification events from level toggles.
    prefix = [(TAKE, 0), (MOD, 0), (DEL, 0), (ADD, 0), (ADD, 0),
              (NOTIFY, 0), (TAKE, 0), (NOTIFY, 1), (TAKE, 0), (TAKE, 0),
              (NOTIFY, 0), (TAKE, 0), (NOTIFY, 3), (NOTIFY, 4), (TAKE, 0),
              (TAKE, 0), (MOD, 0), (TAKE, 0), (NOTIFY, 1), (READ, 0),
              (TAKE, 0), (DEL, 0), (TAKE, 0), (ADD, 0), (TAKE, 0)]
    stats = dict(slot_calls=0, counter_calls=0, linux_trace_operations=0,
                 successful_events=0, empty_waits=0, duplicate_add_rejected=0,
                 missing_ctl_rejected=0, failed_write=0, failed_read=0,
                 nonempty_zero_write=0)
    interest = select.EPOLLIN | select.EPOLLET
    for sem, seed in itertools.product((0, 1), range(16)):
        rng = random.Random(44000 + seed)
        count = STATE.pack(seed % 3, sem)
        subscription = WIRE.pack(0, 0)
        fd = os.eventfd(seed % 3, os.EFD_NONBLOCK | (os.EFD_SEMAPHORE if sem else 0))
        try:
            with select.epoll() as ep:
                trace = prefix + [(rng.randrange(6), rng.choice((0, 1, 4, MAX, MAX+1))) for _ in range(225)]
                for op, value in trace:
                    stats["linux_trace_operations"] += 1
                    rc, poll_result, _ = native(counter, REQUEST.pack(2, 0, 0), count)
                    require(rc == 0, "native counter poll rejected")
                    stats["counter_calls"] += 1
                    ready = int(bool(REPLY.unpack(poll_result)[2] & select.POLLIN))
                    if op in (NOTIFY, READ):
                        req = REQUEST.pack(int(op == NOTIFY), 8, value if op == NOTIFY else 0)
                        cr, msg, count = native(counter, req, count)
                        stats["counter_calls"] += 1
                        actual = amount = 0
                        try:
                            if op == NOTIFY:
                                amount = os.write(fd, struct.pack("<Q", value))
                            else:
                                amount = os.eventfd_read(fd)
                        except OSError as exc:
                            actual = exc.errno
                        require((cr, REPLY.unpack(msg)[1]) == (actual, amount), (sem, seed, op, value))
                        if op == READ:
                            stats["failed_read"] += bool(actual)
                            continue
                        if actual:
                            stats["failed_write"] += 1
                            continue
                        stats["nonempty_zero_write"] += not value and ready
                    rr, answer, subscription = checked(edge, WIRE.pack(op, ready), subscription)
                    stats["slot_calls"] += 1
                    actual = observed = 0
                    try:
                        if op == ADD:
                            ep.register(fd, interest)
                        elif op == MOD:
                            ep.modify(fd, interest)
                        elif op == DEL:
                            ep.unregister(fd)
                        elif op == TAKE:
                            events = ep.poll(0, 1)
                            require(not events or events == [(fd, IN)], events)
                            observed = IN if events else 0
                    except OSError as exc:
                        actual = exc.errno
                    require((rr, answer) == (actual, WIRE.pack(actual, observed)),
                            (sem, seed, op, value, ready, actual, observed))
                    if op == TAKE:
                        stats["successful_events"] += bool(observed)
                        stats["empty_waits"] += not observed
                    stats["duplicate_add_rejected"] += actual == errno.EEXIST
                    stats["missing_ctl_rejected"] += actual == errno.ENOENT
        finally:
            os.close(fd)
    require(all(stats.values()), stats)
    return stats


def main():
    compiler, out = (Path(x).resolve() for x in sys.argv[1:])
    out.mkdir(parents=True)
    require(digest(compiler) == "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54",
            "unexpected HIA compiler")
    source = ROOT / "src/eventfd_epoll_edge.hepta"
    edge, identity = build(compiler, source, out / "edge.so")
    counter, counter_id = build(compiler, ROOT / "src/eventfd_counter.hepta", out / "counter.so")
    count = 0
    for op, ready, registered, pending, cap in itertools.product(range(6), range(3), range(3), range(3), (0, 15, 16, 24)):
        checked(edge, WIRE.pack(op, ready), WIRE.pack(registered, pending), cap)
        count += 1
    for a, b in itertools.product(range(25), range(25)):
        checked(edge, (WIRE.pack(ADD, 1)+bytes(8))[:a], bytes(b))
        count += 1
    metrics = host_campaign(edge, counter)
    data = source.read_text()
    cases = (
        ("drop_write", 'call(wr,ws,wg,wg,w0)', 'call(wr,ws,wg,w0,w0)', (NOTIFY, 1), (1, 0)),
        ("stale_delivery", 'bit.and(td,tp)', 'bit.or(td,tp)', (TAKE, 0), (1, 1)),
        ("duplicate_delivery", 'call(tr,ts,tg,t0,delivery)', 'call(tr,ts,tg,tp,delivery)', (TAKE, 1), (1, 1)),
        ("drop_add", 'call(cr,cs,c1,cd,c0)', 'call(cr,cs,c1,c0,c0)', (ADD, 1), (0, 0)),
        ("drop_mod", 'bit.or(vd,vp)', 'bit.and(vd,vp)', (MOD, 1), (1, 0)),
    )
    controls = {}
    for name, old, new, req, state in cases:
        require(data.count(old) == 1, name)
        changed = out / (name + ".hepta")
        changed.write_text(data.replace(old, new))
        mutant, ident = build(compiler, changed, out / (name + ".so"))
        q, st = WIRE.pack(*req), WIRE.pack(*state)
        require(slot(mutant, q, st) != model(q, st, 16), name)
        controls[name] = ident
    report = {"compiler": digest(compiler), "edge_object": identity, "counter_object": counter_id,
              "native_wire_cases": count, "scope": "one serialized EPOLLIN|EPOLLET slot",
              "guest_epoll_acceptance": "HOLD", "negative_controls": controls, **metrics}
    result = json.dumps(report, indent=2, sort_keys=True) + "\n"
    (out / "report.json").write_text(result)
    print(result, end="")


if __name__ == "__main__":
    main()
