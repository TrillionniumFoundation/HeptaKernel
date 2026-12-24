#!/usr/bin/env python3
"""Actual native boundary and cross-arena owner ordering through the original ABI."""
import ctypes as C
import json, struct, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_native import Native
G=0xa55aa55a5aa55aa5
def main():
    assert __debug__
    d=Path(sys.argv[1]);lock=C.CDLL(str(d/"lock.so")).f0
    lock.argtypes=[C.c_uint64]*6;lock.restype=C.c_uint64
    l=C.CDLL(str(d/"wrapper.so"));address=l.default_pmm_owner_fixture_address;address.argtypes=[];address.restype=C.c_uint64
    owner=address();descriptor=(C.c_uint64*5).from_address(owner-8)
    assert tuple(descriptor)==(G,0,0,0,G)
    a=Native(d/"wrapper.so");b=Native(d/"wrapper.so")
    assert a.call((0,17,0x800000,2))==(0,15) and b.call((0,33,0x900000,3))==(0,30)
    checks=[]
    def blocked(n,root):
        req=C.create_string_buffer(struct.pack("<4Q",3,0,0,0));rep=C.create_string_buffer(b"\xaa"*16)
        before=bytes(n.state_storage);d0=tuple(descriptor)
        st=n.entry(req,32,rep,16,n.state_ptr,n.capacity)
        assert st==0x80000007 and rep.raw==b"\xaa"*16+b"\0" and bytes(n.state_storage)==before and tuple(descriptor)==d0
        assert root.snapshot()==(other_snapshot if root is b else first_snapshot)
    for n,other in ((a,b),(b,a)):
        first_snapshot=a.snapshot();other_snapshot=b.snapshot()
        token=lock(owner,24,n.state_ptr,n.capacity,0,255);assert token>>52==0 and token&1023==513
        blocked(other,n)
        before=tuple(descriptor)
        assert lock(owner,24,other.state_ptr,other.capacity,1,token)==9<<52 and tuple(descriptor)==before
        assert lock(owner,24,n.state_ptr,n.capacity,1,token)==0
        assert other.call((3,0,0,0))==(0,30 if other is b else 15)
        assert a.snapshot()==first_snapshot and b.snapshot()==other_snapshot
        checks.append("cross_arena_busy_wrong_state_and_retry")
    fresh=(C.c_uint64*5)(G,0,0,0,G);rp=C.addressof(fresh)+8
    maxgen=(1<<42)-1;fresh[1]=(maxgen-1)<<10
    tok=lock(rp,24,a.state_ptr,a.capacity,0,255)
    assert tok==(maxgen<<10)|513 and tuple(fresh)==(G,tok,a.state_ptr,a.capacity,G)
    assert lock(rp,24,a.state_ptr,a.capacity,1,tok)==0
    old=tuple(fresh);assert old==(G,maxgen<<10,0,0,G)
    assert lock(rp,24,a.state_ptr,a.capacity,0,0)==8<<52 and tuple(fresh)==old
    assert lock(rp,24,a.state_ptr,a.capacity,1,tok)==9<<52 and tuple(fresh)==old
    checks.append("last_generation_no_wrap_and_stale")
    # Native lock stores these opaque ABI words only. No invalid address is
    # dereferenced or passed to the original borrowed-memory allocator.
    fresh[1]=0
    for ptr,extent in ((0,0),(0,(1<<64)-1),((1<<64)-1,0),((1<<64)-1,(1<<64)-1),(a.state_ptr,1),(a.state_ptr,8256)):
        tok=lock(rp,24,ptr,extent,0,0);assert tok>>52==0 and tuple(fresh)==(G,tok,ptr,extent,G)
        before=tuple(fresh)
        for badptr,badlen in ((ptr^1,extent),(ptr,extent^1)):
            assert lock(rp,24,badptr,badlen,1,tok)==9<<52 and tuple(fresh)==before
        assert lock(rp,24,ptr,extent,1,tok)==0
        checks.append("opaque_state_words_exact_binding")
    print(json.dumps(dict(status="PASS",checks=checks,opaque_words_not_dereferenced=True,default_runtime_integrated=False)))
if __name__=="__main__":main()
