#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare a persistent HIA lease ledger and compose it with native close receipts."""
import ctypes
import errno
import json
import os
import random
import runpy
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = runpy.run_path(str(ROOT / "tests/test_vfs_fd_final_close.py"))
build, bind, sha = (TOOLS[k] for k in ("build", "bind", "sha"))
Q, R, SLOT = struct.Struct("<3Q"), struct.Struct("<5Q"), struct.Struct("<5Q")
MAX = (1 << 64) - 1
OID = 101


def oracle(q, state, capacity):
    if capacity < R.size:
        return 1, b"", state
    malformed = (2, R.pack(2, 0, 0, 0, 0), state)
    def refusal(number):
        return 0, R.pack(0, -number & MAX, 0, 0, 0), state
    if len(q) != Q.size or len(state) != SLOT.size:
        return malformed
    op, requested, operand = Q.unpack(q)
    obj, aliases, a, b, epoch = SLOT.unpack(state)
    if not obj or aliases > 64 or max(a,b)>epoch or (a and a==b) or op > 3:
        return malformed
    if requested != obj:
        return refusal(errno.EBADF)
    issued = 0
    if op == 0:
        if operand > 1:
            return malformed
        if not aliases:
            return refusal(errno.EBADF)
        if (a,b)[operand]:
            return refusal(errno.EBUSY)
        if epoch == MAX:
            return refusal(errno.EOVERFLOW)
        epoch += 1
        issued = epoch
        if operand == 0: a = issued
        else: b = issued
    elif op == 1:
        if not operand or operand not in (a,b):
            return refusal(errno.EBADF)
        if operand == a: a = 0
        else: b = 0
    elif op == 2:
        if not aliases:
            return refusal(errno.EBADF)
        if operand != aliases - 1:
            return malformed
        aliases -= 1
    elif operand:
        return malformed
    return 0, R.pack(0,0,aliases,issued,int(not (aliases or a or b))), SLOT.pack(obj,aliases,a,b,epoch)


class Ledger:
    def __init__(self, fn, state):
        self.fn = fn
        self.live = ctypes.create_string_buffer(b"L" * 7 + state + b"R" * 5,
                                                len(state) + 12)
        self.state, self.calls = state, 0

    def check(self, request, capacity=48):
        self.calls += 1
        prefix, suffix = b"Q" * 3, b"q" * 7
        srcbytes = prefix + request + suffix
        src = ctypes.create_string_buffer(srcbytes, len(srcbytes))
        dst = ctypes.create_string_buffer(b"D" * (capacity + 12), capacity + 12)
        code, result, updated = oracle(request, self.state, capacity)
        actual = self.fn(ctypes.addressof(src) + 3, len(request),
                         ctypes.addressof(dst) + 5, capacity,
                         ctypes.addressof(self.live) + 7, len(self.state))
        assert (actual, src.raw, dst.raw, self.live.raw) == (
            code, srcbytes, b"D" * 5 + result + b"D" * (capacity + 7 - len(result)),
            b"L" * 7 + updated + b"R" * 5), ("native", request.hex(), self.state.hex(), capacity)
        self.state = updated
        return R.unpack(result) if result else None


def campaign(fn):
    rng=random.Random(0xD1F6)
    calls=0
    for aliases in range(65):
        for epoch in (0,7,MAX-2,MAX-1,MAX):
            l=Ledger(fn,SLOT.pack(OID,aliases,0,0,epoch))
            for _ in range(64):
                _,n,a,b,e=SLOT.unpack(l.state)
                op=rng.randrange(4)
                choices=((0,1,2),(0,a,b,e,(e-1)&MAX),(n,(n-1)&MAX,MAX),(0,0,1))
                l.check(Q.pack(op,rng.choice((OID,OID,OID,OID+1)),rng.choice(choices[op])),
                        rng.choice((39,40,48,64)))
            calls+=l.calls
    good=SLOT.pack(OID,1,0,0,0)
    for payload in (b"",good[:-1],good+b"X",SLOT.pack(0,1,0,0,0),
                    SLOT.pack(OID,65,0,0,0),SLOT.pack(OID,1,8,0,7),
                    SLOT.pack(OID,1,7,7,7)):
        l=Ledger(fn,payload); l.check(Q.pack(3,OID,0)); calls+=l.calls
    l=Ledger(fn,good)
    for n in range(25):
        l.check((Q.pack(3,OID,0)+b"X")[:n],0)
        l.check((Q.pack(3,OID,0)+b"X")[:n])
    l.check(Q.pack(MAX,OID,0))
    return calls+l.calls


def composed(fn, close):
    calls=closes=host_calls=0
    with tempfile.TemporaryDirectory() as td:
        path=Path(td)/"file"; path.write_bytes(b"stable")
        for n in range(1,9):
            for order in ((0,1),(1,0)):
                owned=os.open(path,os.O_RDONLY); fds=[owned]
                try:
                    for _ in range(n-1): fds.append(os.dup(owned))
                    rows=[(0,0,0,0)]*64
                    assert max(fds)<64
                    for i,fd in enumerate(fds): rows[fd]=(i+7,OID,1,0)
                    table=ctypes.create_string_buffer(TOOLS["table"](rows))
                    live=Ledger(fn,SLOT.pack(OID,n,0,0,0))
                    t=[live.check(Q.pack(0,OID,j))[3] for j in range(2)]
                    assert t==[1,2]
                    assert live.check(Q.pack(0,OID,0))[1]==(-errno.EBUSY&MAX)
                    # Release and reacquire slot 0 while slot 1 stays pinned.
                    live.check(Q.pack(1,OID,t[0]))
                    t[0]=live.check(Q.pack(0,OID,0))[3]
                    assert t==[3,2]
                    assert live.check(Q.pack(1,OID,1))[1]==(-errno.EBADF&MAX)
                    for i,fd in enumerate(fds):
                        q=ctypes.create_string_buffer(TOOLS["Q"].pack(fd,i+7))
                        rep=ctypes.create_string_buffer(40)
                        assert close(ctypes.addressof(q),16,ctypes.addressof(rep),40,
                                     ctypes.addressof(table),2048)==0
                        assert R.unpack(rep.raw)==(0,0,OID,i+8,n-i-1)
                        assert live.check(Q.pack(2,OID,n-i-1))==(0,0,n-i-1,0,0)
                        closes+=1; os.close(fd); fds[i]=-1; host_calls+=1
                    assert live.check(Q.pack(3,OID,0))==(0,0,0,0,0)
                    assert live.check(Q.pack(1,OID,t[order[0]]))==(0,0,0,0,0)
                    assert live.check(Q.pack(1,OID,t[order[0]]))[1]==(-errno.EBADF&MAX)
                    assert live.check(Q.pack(0,OID,order[0]))[1]==(-errno.EBADF&MAX)
                    assert live.check(Q.pack(1,OID,t[order[1]]))==(0,0,0,0,1)
                    calls+=live.calls
                finally:
                    for fd in fds:
                        if fd>=0: os.close(fd)
    return calls,closes,host_calls


def main():
    compiler, out = (Path(x).resolve() for x in sys.argv[1:])
    out.mkdir(parents=True)
    assert sha(compiler) == "87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    subject, close = (ROOT / "src" / (x + ".hepta")
                      for x in ("vfs_fd_two_borrow", "vfs_fd_final_close"))
    objects = {"inflight": build(compiler, subject, out / "inflight.so"),
               "close": build(compiler, close, out / "close.so")}
    n = campaign(bind(out / "inflight.so"))
    c, native_closes, host_closes = composed(bind(out / "inflight.so"), bind(out / "close.so"))
    controls = (
        ("ignore-second", "bit.or(pa,pb)", "bit.or(pa,pa)", (3,OID,0), (OID,0,0,2,2)),
        ("token", "bool.or(matcha,matchb)", "bool.or(matcha,nonzero)", (1,OID,7), (OID,0,8,9,9)),
        ("wrong-slot", "select(uf,u16,u24)", "select(uf,u24,u16)", (1,OID,8), (OID,0,8,9,9)),
        ("duplicate", "bool.or(empty,distinct)", "bool.or(empty,az)", (3,OID,0), (OID,0,8,9,9)),
        ("saturation", "compare.eq(chosen,vac_v0)", "compare.eq(chosen,chosen)", (0,OID,1), (OID,1,8,9,9)),
        ("overflow", "compare.lt(ee,max)", "compare.le(ee,max)", (0,OID,0), (OID,1,0,0,MAX)),
    )
    source = subject.read_text()
    for name, old, new, q, state in controls:
        assert source.count(old) == 1
        mutant = out / (name + ".hepta")
        mutant.write_text(source.replace(old, new))
        objects[name] = build(compiler, mutant, out / (name + ".so"))
        try:
            Ledger(bind(out / (name + ".so")), SLOT.pack(*state)).check(Q.pack(*q))
        except AssertionError as exc:
            assert exc.args[0][0] == "native", exc
        else:
            raise AssertionError("undetected " + name)
        print("detected", name)
    report = dict(compiler=sha(compiler), persistent_ledger_calls=n+c,
                  native_final_close_receipts=native_closes, host_close_calls=host_closes,
                  global_reclamation=False, serialized_only=True, simultaneous_live_leases=2,
                  negative_controls=len(controls), objects=objects)
    (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
