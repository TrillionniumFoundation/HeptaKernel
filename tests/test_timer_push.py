#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact native append + unchanged native pop; no synchronization claim."""
import ctypes
import hashlib
import json
import mmap
import random
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_timer_pop as pop

ROOT = Path(__file__).resolve().parents[1]
REQ = struct.Struct("<QQQ")
P = pop.PAIR
R = pop.RESULT
LIMIT = pop.LIMIT
MAX = pop.GEN_MAX
N = pop.N
S = pop.STATE_BYTES
B = pop.POISON

def oracle(req, st, cap):
    def refuse(code):
        return code, R.pack(code, 0, 0, 0), st
    if cap < R.size:
        return 1, b"", st
    if len(req) != REQ.size or len(st) != S:
        return refuse(2)
    exp, when, token = REQ.unpack(req)
    gen, count = P.unpack_from(st)
    if when > LIMIT or token == 0 or count > N:
        return refuse(2)
    if exp != gen:
        return refuse(5)
    rows = list(P.iter_unpack(st[P.size:P.size * (count + 1)]))
    if any(t > LIMIT or k == 0 for t, k in rows):
        return refuse(2)
    if count == N:
        return refuse(7)
    if gen == MAX:
        return refuse(6)
    rows.append((when, token))
    new = P.pack(gen+1, len(rows)) + b"".join(P.pack(*r) for r in rows)
    new += st[len(new):]
    return 0, R.pack(0, gen+1, token, when), new

def check(fn, req, st, cap=32):
    a = B * 3 + req + B * 5
    x = ctypes.create_string_buffer(a, len(a))
    y = ctypes.create_string_buffer(B * (cap + 12), cap + 12)
    z = ctypes.create_string_buffer(B * 7 + st + B * 9, len(st) + 16)
    rc, reply, expected = oracle(req, st, cap)
    got = fn(ctypes.addressof(x)+3, len(req), ctypes.addressof(y)+5, cap,
             ctypes.addressof(z)+7, len(st))
    assert got == rc, (got, rc, req.hex())
    assert y.raw == B*5 + reply + B*(cap+7-len(reply))
    assert z.raw == B*7 + expected + B*9
    assert x.raw == a
    return ctypes.string_at(ctypes.addressof(z)+7, len(st))

def bind(path):
    f = ctypes.CDLL(str(path.resolve())).f0
    f.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
    f.restype = ctypes.c_uint32
    return f

def edges(fn):
    ps = mmap.PAGESIZE
    prot = ctypes.CDLL(None, use_errno=True).mprotect
    prot.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    prot.restype = ctypes.c_int
    with mmap.mmap(-1, ps*6, prot=mmap.PROT_READ|mmap.PROT_WRITE) as mem:
        base = ctypes.addressof(ctypes.c_char.from_buffer(mem))
        q = REQ.pack(17, LIMIT, MAX)
        st = pop.state(17, [(10,i+1) for i in range(N-1)])
        rq, out, live = base+ps-len(q), base+3*ps-32, base+5*ps-S
        ctypes.memmove(rq,q,len(q)); ctypes.memmove(live,st,S)
        assert prot(base, ps, mmap.PROT_READ)==0
        for i in (1,3,5):
            assert prot(base+i*ps,ps,0)==0
        rc, rep, new = oracle(q,st,32)
        assert fn(rq,len(q),out,32,live,S)==rc
        assert ctypes.string_at(out,32)==rep
        assert ctypes.string_at(live,S)==new
        assert fn(base+ps,0,base+3*ps,0,base+5*ps,0)==1
        assert fn(base+ps,0,out,32,base+5*ps,0)==2
    return 3

def campaign(fn, remove):
    cases=0
    samples=[[],[(2,1),(2,9)],[(0,0)],[(LIMIT+1,1)],
             [(5,i+1) for i in range(N-1)],
             [(5,i+1) for i in range(N)],
             [(5,i+1) for i in range(N-1)]+[(0,0)]]
    for g in (0,1,MAX-1,MAX):
        for delta in (0,1):
            for rows in samples:
                for when in (0,5,LIMIT,LIMIT+1):
                    for tok in (0,1,MAX):
                        for cap in (31,32,39):
                            check(fn,REQ.pack((g+delta)&MAX,when,tok),pop.state(g,rows),cap)
                            cases+=1
    for qlen in range(32):
        for slen in (0,15,S-1,S,S+1):
            check(fn,(REQ.pack(1,2,3)+bytes(32))[:qlen],
                  (pop.state(1,[])+b"X")[:slen])
            cases+=1
    for bad in (129,MAX):
        check(fn,REQ.pack(0,0,1),pop.state(0,[],bad)); cases+=1
    rnd=random.Random(0x813D0)
    mixed=0
    for trace in range(40):
        st=pop.state(0,[])
        for _ in range(180):
            g,c=P.unpack_from(st)
            if c==0 or (c<N and rnd.random()<.63):
                req=REQ.pack(g,rnd.randrange(10),rnd.getrandbits(64) or 1)
                st=check(fn,req,st)
                check(fn,req,st) # stale replay against newly advanced generation
                mixed+=2
            else:
                req=P.pack(g,9)
                st=pop.check(remove,req,st,32)
                pop.check(remove,req,st,32)
                mixed+=2
        while P.unpack_from(st)[1]:
            g=P.unpack_from(st)[0]
            st=pop.check(remove,P.pack(g,9),st,32); mixed+=1
    return cases+edges(fn),mixed

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def build(compiler,source,out):
    obj=out.with_suffix(".o")
    with source.open("rb") as inp,obj.open("wb") as dst:
        subprocess.run([str(compiler)],stdin=inp,stdout=dst,check=True)
    assert obj.stat().st_size>0
    assert not subprocess.check_output(["nm","-u",str(obj)]).strip()
    subprocess.run(["ld","-shared","-z","noexecstack","-o",str(out),str(obj)],check=True)
    a=out.with_suffix(".object.text")
    b=out.with_suffix(".shared.text")
    for f,t in ((obj,a),(out,b)):
        subprocess.run(["objcopy","-O","binary","-j",".text",str(f),str(t)],check=True)
    assert a.read_bytes()==b.read_bytes()
    return {"source":sha(source),"object":sha(obj),"text":sha(a)}

def main():
    compiler=Path(sys.argv[1]).resolve()
    out=Path(sys.argv[2]).resolve()
    out.mkdir(parents=True,exist_ok=False)
    assert sha(compiler)=="87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54"
    src=ROOT/"src/timer_push.hepta"
    parent=ROOT/"src/timer_pop.hepta"
    marker=b"fn row_offset("
    assert src.read_bytes().split(marker,1)[1]==parent.read_bytes().split(marker,1)[1]
    mut=out/"mutant.hepta"
    a=src.read_bytes()
    old=b"int.add.wrap(pgen,pone)"
    assert a.count(old)==1
    mut.write_bytes(a.replace(old,b"int.mul.wrap(pgen,pone)"))
    reports={}
    for name,p in (("push",src),("pop",parent),("mutant",mut)):
        reports[name]=build(compiler,p,out/(name+".so"))
    fn=bind(out/"push.so"); remove=bind(out/"pop.so")
    n,m=campaign(fn,remove)
    try:
        check(bind(out/"mutant.so"),REQ.pack(9,1,22),pop.state(9,[]))
    except AssertionError:
        negative=True
    else:
        raise AssertionError("lost-generation negative control passed")
    result={"push_calls":n,"mixed_calls":m,"negative_control":negative,
            "objects":reports,"native":True,"full_linux_acceptance":"HOLD",
            "exclusive_owner_required":True,"actual_task_wake":False}
    (out/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
