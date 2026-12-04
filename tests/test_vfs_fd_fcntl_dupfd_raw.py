#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native raw F_DUPFD admission; independent Linux syscall and bounded state oracle."""
import ctypes as C
import errno
import json
import mmap
import os
from pathlib import Path
import resource
import runpy
import struct
import sys
import random

ROOT = Path(__file__).resolve().parents[1]
p = runpy.run_path(str(ROOT / "tests/test_vfs_fd_duplicate_lowest.py"))
build, bind, sha, guard, pack_rows, R, S, Q, MAX, LOCK = (
    p[k] for k in ("build", "bind", "sha", "guard", "pack_rows", "R", "S", "Q", "MAX", "LOCK"))
RAW = struct.Struct("<4Q")
MASK = (1 << 32) - 1
HIGH = 0xA5C31F4800000000

def oracle(req, table, cap):
    if len(req) != RAW.size:
        return p["oracle"](b"", table, cap)
    fd, cmd, arg, generation = RAW.unpack(req)
    # Only F_DUPFD belongs to this bounded entry point.
    low = arg & MASK if cmd & MASK == 0 else MAX
    return p["oracle"](Q.pack(fd & MASK, generation, low), table, cap)

def check(fn, req, table, cap=40):
    status, reply, after = oracle(req, table, cap)
    q, r, t = guard(req), guard(b"?" * cap), guard(table)
    rc = fn(C.addressof(q)+5, len(req), C.addressof(r)+5, cap,
            C.addressof(t)+5, len(table))
    assert (rc,q.raw,r.raw,t.raw)==(status,guard(req).raw,
        guard(reply+b"?"*(cap-len(reply))).raw,guard(after).raw), (req.hex(),rc,status,r.raw.hex(),reply.hex())
    return status, reply, after

def native_campaign(fn):
    rng = random.Random(0xFC72)
    total = accepted = 0
    for n in (0,1,2,3,17,64):
        for _ in range(90):
            rows = [(rng.randrange(8), 0, 0, 0) if rng.randrange(2) else
                    (rng.randrange(8), 100+i, 1+rng.randrange(3), 0) for i in range(n)]
            table=pack_rows(rows)
            fd=rng.randrange(n+2)
            generation=rows[fd][0] if fd<n else 0
            for cmd in (0, HIGH, 0x7fffffff, HIGH|0x7fffffff):
                for arg in (0, n, 0xffffffff, HIGH|rng.randrange(n+1), 0x80000000):
                    for rawfd in (fd, HIGH|fd):
                        for g in (generation, generation+1):
                            status, rep, _ = check(fn,RAW.pack(rawfd,cmd,arg,g),table)
                            total += 1
                            accepted += status==0 and R.unpack(rep)[1]==0
    table=pack_rows([(3,101,3,0),(MAX-1,0,0,0),(0,0,0,0)])
    for length in range(49):
        for cap in (0,39,40,41):
            check(fn,(RAW.pack(0,0,1,3)+b"x"*16)[:length],table,cap);total+=1
    for length in (0,1,31,32,33,64,2048,2049):
        check(fn,RAW.pack(HIGH, HIGH, HIGH|1,3),(table+bytes(2049))[:length]);total+=1
    for rows in ([(3,101,3,0),(0,0,0,0)], [(3,101,3,0),(0,9,0,0)],
                 [(3,101,3,7),(0,0,0,0)], [(3,101,3,0),(MAX-1,0,0,0)]):
        for g in (3,HIGH|3):
            for c in (0,HIGH|0x7fffffff):
                check(fn,RAW.pack(HIGH,c,HIGH|1,g),pack_rows(rows));total+=1
    return total,accepted


def edges(fn):
    prot=C.CDLL(None,use_errno=True).mprotect
    prot.argtypes=(C.c_void_p,C.c_size_t,C.c_int);prot.restype=C.c_int
    ps=mmap.PAGESIZE
    table=pack_rows([(3,101,3,0),(0,0,0,0)])
    req=RAW.pack(HIGH,HIGH,HIGH|1,3)
    with mmap.mmap(-1,6*ps,prot=mmap.PROT_READ|mmap.PROT_WRITE) as mem:
        base=C.addressof(C.c_char.from_buffer(mem))
        q,r,t=base+ps-len(req),base+3*ps-40,base+5*ps-len(table)
        C.memmove(q,req,len(req));C.memmove(t,table,len(table))
        assert prot(base,ps,mmap.PROT_READ)==0
        for i in (1,3,5): assert prot(base+i*ps,ps,0)==0
        status,reply,after=oracle(req,table,40)
        assert fn(q,len(req),r,40,t,len(table))==status
        assert C.string_at(r,40)==reply and C.string_at(t,len(table))==after
        assert fn(base+ps,0,base+3*ps,0,base+5*ps,0)==1
        assert fn(base+ps,0,r,40,base+5*ps,0)==2
        assert C.string_at(r,40)==R.pack(2,0,0,0,0)
    return 3

def linux(fn):
    call=C.CDLL(None,use_errno=True).syscall
    call.restype=C.c_long
    call.argtypes=(C.c_long,C.c_ulong,C.c_ulong,C.c_ulong)
    original=resource.getrlimit(resource.RLIMIT_NOFILE)
    assert original[0]>=36
    fd=os.memfd_create("hepta-raw-dupfd",os.MFD_CLOEXEC)
    owned=set()
    rows=[(0,0,0,0)]*36
    assert fd<32
    rows[fd]=(9,101,3,0)
    state=pack_rows(rows)
    records=[]
    def both(a,c,m):
        nonlocal state
        status,rep,after=check(fn,RAW.pack(a,c,m,9),state)
        assert status==0
        _,e,index,g,obj=R.unpack(rep)
        C.set_errno(0)
        actual=call(72,a,c,m)
        err=C.get_errno()
        assert (actual,err)==((-1,(-e)&MAX) if e else (index,0))
        if not e:
            owned.add(actual)
            assert obj==101 and g==S.unpack_from(state,index*32)[0]+1
            assert os.fstat(actual)==os.fstat(fd)
        records.append([a& MASK,c & MASK,m & MASK,a>>32,c>>32,m>>32,actual if actual<0 else actual-32,err])
        state=after
    try:
        for i in range(32,36):
            try: os.fstat(i)
            except OSError as e: assert e.errno==errno.EBADF
            else: raise RuntimeError("comparison slots not private")
        resource.setrlimit(resource.RLIMIT_NOFILE,(36,original[1]))
        for a,c,m in ((fd,0,32),(HIGH|fd,HIGH,HIGH|32),(fd,HIGH,32),(HIGH|fd,0,32),
                      (fd,0,HIGH|32),(fd,0,36),(fd,0,0xffffffff),(fd,0,0x80000000),
                      (fd,HIGH|0x7fffffff,32),(HIGH|0xffffffff,0,0xffffffff),
                      (HIGH|0xffffffff,HIGH|0x7fffffff,32)):
            both(a,c,m)
        assert len(owned)==4
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE,original)
        for i in owned: os.close(i)
        os.close(fd)
    # source fd can vary by runner: normalize only the recorded valid source identity.
    for rec in records:
        if rec[0]==fd: rec[0]="source"
    return records

def main():
    compiler=Path(sys.argv[1]).resolve()
    out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=False)
    assert sha(compiler)==LOCK
    src=ROOT/"src/vfs_fd_fcntl_dupfd_raw.hepta"
    objects={"raw":build(compiler,src,out/"raw.so")}
    fn=bind(out/"raw.so")
    total,accepted=native_campaign(fn)
    edge_count=edges(fn)
    linux_results=linux(fn)
    table=pack_rows([(3,101,3,0),(0,0,0,0),(0,0,0,0)])
    controls=[
      ("fd-width","bit.and(rawfd,mask32)","bit.or(rawfd,rawfd)",RAW.pack(HIGH,0,1,3)),
      ("cmd-width","bit.and(rawcmd,mask32)","bit.or(rawcmd,rawcmd)",RAW.pack(0,HIGH,1,3)),
      ("arg-width","bit.and(rawarg,mask32)","bit.or(rawarg,rawarg)",RAW.pack(0,0,HIGH|1,3)),
      ("fd-error-order","branch covered read_source(dr,dt,sf,sg,low,count) bad(dr)","branch covered read_source(dr,dt,sf,sg,low,count) invalid(dr)",RAW.pack(HIGH|0xffffffff,0x7fffffff,1,3)),
      ("command-check","compare.eq(cmd,cmdzero)","compare.eq(cmd,cmd)",RAW.pack(0,0x7fffffff,1,3)),
    ]
    data=src.read_text()
    for name,old,new,req in controls:
        assert data.count(old)==1
        mut=out/(name+".hepta");mut.write_text(data.replace(old,new))
        target=out/(name+".so");objects[name]=build(compiler,mut,target)
        try: check(bind(target),req,table)
        except AssertionError: pass
        else: raise AssertionError("undetected control "+name)
    report=dict(native_calls=total,native_accepted=accepted,linux=linux_results,objects=objects,
                compiled_controls=len(controls),protected_edges=edge_count,compiler=LOCK,guest_executed=False,full_linux_acceptance="HOLD")
    (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__": main()
