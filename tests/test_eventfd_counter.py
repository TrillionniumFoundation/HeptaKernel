#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native HIA eventfd state and compare Linux descriptor behavior."""
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import random
import select
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REQUEST = struct.Struct("<QQQ")
REPLY = struct.Struct("<QQQ")
STATE = struct.Struct("<QQ")
MAX = 2**64 - 2
BAD = errno.EINVAL
AGAIN = errno.EAGAIN
GUARD = b"\xA5"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(compiler, source, path):
    obj = path.with_suffix(".o")
    with source.open("rb") as ins, obj.open("wb") as outs:
        subprocess.run([str(compiler)], stdin=ins, stdout=outs, check=True)
    require(obj.stat().st_size > 0, "HIA compiler emitted an empty object")
    require(not subprocess.check_output(["nm", "-u", obj]).strip(), "external symbols")
    subprocess.run(["ld", "-shared", "-z", "noexecstack", "-o", path, obj], check=True)
    texts = [path.with_suffix(".object.text"), path.with_suffix(".shared.text")]
    for binary, result in zip((obj, path), texts, strict=True):
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", binary, result], check=True)
    require(texts[0].read_bytes() == texts[1].read_bytes(), "object/shared text changed")
    function = ctypes.CDLL(str(path.resolve())).f0
    function.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
    function.restype = ctypes.c_uint32
    return function, {"source": digest(source), "object": digest(obj), "text": digest(texts[0])}


def native(fn, request, state, capacity=24):
    q = GUARD * 3 + request + GUARD * 8
    s = GUARD * 7 + state + GUARD * 5
    src = ctypes.create_string_buffer(q, len(q))
    dst = ctypes.create_string_buffer(GUARD * (capacity + 14), capacity + 14)
    live = ctypes.create_string_buffer(s, len(s))
    rc = fn(ctypes.addressof(src) + 3, len(request), ctypes.addressof(dst) + 5,
            capacity, ctypes.addressof(live) + 7, len(state))
    n = 24 if capacity >= 24 else 0
    require(src.raw == q, "request changed")
    require(live.raw[:7] == s[:7] and live.raw[-5:] == s[-5:], "state guards changed")
    require(dst.raw[:5] == GUARD * 5 and dst.raw[5+n:] == GUARD * (capacity + 9 - n),
            "response guards changed")
    return rc, dst.raw[5:5+n], live.raw[7:-5]


def mask(count):
    return (select.POLLIN if count else 0) | (select.POLLOUT if count < MAX else 0)


def reference(q, state, capacity):
    if capacity < 24:
        return 1, b"", state
    def error(code, flags=0):
        return code, REPLY.pack(code, 0, flags), state
    if len(q) != 24 or len(state) != 16:
        return error(BAD)
    op, width, value = REQUEST.unpack(q)
    count, sem = STATE.unpack(state)
    if sem not in (0, 1) or count > MAX:
        return error(BAD)
    if op == 2 and width == value == 0:
        return 0, REPLY.pack(0, 0, mask(count)), state
    if op == 0 and width >= 8 and value == 0:
        if count == 0:
            return error(AGAIN, mask(count))
        result = 1 if sem else count
        after = count - result
    elif op == 1 and width == 8 and value <= MAX:
        if count + value > MAX:
            return error(AGAIN, mask(count))
        result = 8
        after = count + value
    else:
        return error(BAD)
    return 0, REPLY.pack(0, result, mask(after)), STATE.pack(after, sem)


def model_campaign(fn):
    calls = 0
    for count in (0, 1, 2, 7, MAX - 1, MAX, MAX + 1):
        for sem in (0, 1, 2):
            state = STATE.pack(count, sem)
            for op in (0, 1, 2, 3):
                for width in (0, 7, 8, 9, 16):
                    for val in (0, 1, 2, MAX - 1, MAX, MAX + 1):
                        q = REQUEST.pack(op, width, val)
                        for cap in (0, 23, 24, 32):
                            require(native(fn, q, state, cap) == reference(q, state, cap),
                                    (q.hex(), state.hex(), cap))
                            calls += 1
    for qlen in range(33):
        for slen in range(25):
            q = (REQUEST.pack(1, 8, 1) + bytes(8))[:qlen]
            state = (STATE.pack(0, 0) + bytes(8))[:slen]
            require(native(fn, q, state) == reference(q, state, 24), (qlen, slen))
            calls += 1
    return calls


def host_campaign(fn):
    calls = 0
    classes = {"read": 0, "write": 0, "read_again": 0, "write_again": 0,
               "invalid": 0, "poll": 0, "at_capacity": 0}
    edge = [
        (0, 0, 0), (0, 8, 0), (1, 7, 10), (1, 8, MAX),
        (1, 8, 1), (1, 8, 0), (1, 8, MAX + 1),
        (0, 16, 0), (2, 0, 0), (0, 8, 0),
    ]
    for sem in (0, 1):
        for seed in range(16):
            rng = random.Random(1800 + seed)
            initial = seed % 4
            state = STATE.pack(initial, sem)
            fd = os.eventfd(initial, os.EFD_NONBLOCK | (os.EFD_SEMAPHORE if sem else 0))
            try:
                poller = select.poll()
                poller.register(fd, select.POLLIN | select.POLLOUT)
                def poll_mask():
                    return sum(bits for _, bits in poller.poll(0))

                cases = edge + [
                    rng.choice([(0, rng.choice([7, 8, 16]), 0),
                                (1, rng.choice([7, 8, 8]),
                                 rng.choice([0, 1, 7, MAX, MAX + 1])),
                                (2, 0, 0)])
                    for _ in range(250)
                ]
                for op, width, value in cases:
                    request = REQUEST.pack(op, width, value)
                    rc, payload, after = native(fn, request, state)
                    expected = reference(request, state, 24)
                    require((rc, payload, after) == expected, (seed, sem, op, width, value))
                    err = count = 0
                    try:
                        if op == 0:
                            word = os.read(fd, width)
                            require(len(word) == 8, "Linux read width")
                            count = int.from_bytes(word, "little")
                        elif op == 1:
                            count = os.write(fd, value.to_bytes(8, "little")[:width])
                    except OSError as exc:
                        err = exc.errno
                    ready = poll_mask()
                    require(err == rc, ("Linux errno", seed, sem, op, width, value, err, rc))
                    _, amount, reply_mask = REPLY.unpack(payload)
                    require(count == amount and (err == BAD or reply_mask == ready),
                            ("Linux payload/readiness", seed, sem, op, width, value))
                    prc, pp, ps = native(fn, REQUEST.pack(2, 0, 0), after)
                    require((prc, pp, ps) == (0, REPLY.pack(0, 0, ready), after),
                            ("Linux post-operation poll", seed, sem, op))
                    classes["at_capacity"] += ready == select.POLLIN
                    key = ("invalid" if err == BAD else
                           ("read_again" if op == 0 else "write_again") if err == AGAIN else
                           ("read", "write", "poll")[op])
                    classes[key] += 1
                    state = after
                    calls += 2
            finally:
                os.close(fd)
    require(all(classes.values()), classes)
    return calls, classes


def main():
    compiler, output = map(lambda x: Path(x).resolve(), sys.argv[1:])
    output.mkdir(parents=True)
    require(digest(compiler) == "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54",
            "incorrect compiler identity")
    source = ROOT / "src/eventfd_counter.hepta"
    fn, identity = build(compiler, source, output / "eventfd.so")
    calls = model_campaign(fn)
    host, classes = host_campaign(fn)
    data = source.read_text()
    mutants = (
        ("reset", "select(bissema,bone,bc)", "select(bissema,bone,bone)", (0,8,0), (3,0)),
        ("sem", "select(bissema,bone,bc)", "select(bissema,bc,bc)", (0,8,0), (3,1)),
        ("saturation", "compare.le(ta,available)", "compare.le(ta,tmax)", (1,8,1), (MAX,0)),
        ("poll_ceiling", "compare.lt(c,cap)", "compare.le(c,cap)", (2,0,0), (MAX,0)),
        ("invalid_width", "compare.eq(ww,we)", "compare.ge(ww,we)", (1,9,1), (0,0)),
        ("read_empty", "compare.gt(cc,czero)", "compare.ge(cc,czero)", (0,8,0), (0,0)),
    )
    controls = {}
    for name, old, new, request, state in mutants:
        require(data.count(old) == 1, name)
        mutant = output / (name + ".hepta")
        mutant.write_text(data.replace(old, new))
        fn_bad, ident = build(compiler, mutant, output / (name + ".so"))
        q, st = REQUEST.pack(*request), STATE.pack(*state)
        require(native(fn_bad, q, st) != reference(q, st, 24), name)
        controls[name] = ident
    report = {"compiler": digest(compiler), "source_objects": identity,
              "model_native_calls": calls, "linux_native_calls": host,
              "linux_operations": host // 2, "linux_observed": classes,
              "negative_controls": controls, "guest_acceptance": "HOLD"}
    serialized = json.dumps(report, indent=2, sort_keys=True) + "\n"
    (output / "report.json").write_text(serialized)
    print(serialized, end="")


if __name__ == "__main__":
    main()
