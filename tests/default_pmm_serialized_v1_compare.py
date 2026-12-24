#!/usr/bin/env python3
"""Actual default six-word allocator ABI through the opt-in native serial owner."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_native as original_tests
BASE_NATIVE=original_tests.Native
METHODS=("boundaries","alignment","invalid","header_corruption","bitmap_corruption","contiguous_runs","free_runs","exact_claim_runs","query_free_runs","query_first_runs","randomized","maximum")
STATUS=lambda code:code<<52
G=0xa55aa55a5aa55aa5
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--wrapper",type=Path,required=True);p.add_argument("--original",type=Path,required=True);p.add_argument("--lock",type=Path,required=True);p.add_argument("--output",type=Path,required=True);p.add_argument("--negative",action="store_true");a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=False)
    lock=ctypes.CDLL(str(a.lock.resolve())).f0;lock.argtypes=[ctypes.c_uint64]*6;lock.restype=ctypes.c_uint64
    lib=ctypes.CDLL(str(a.wrapper.resolve()));descriptor=lib.default_pmm_owner_fixture_address;descriptor.argtypes=[];descriptor.restype=ctypes.c_uint64
    ptr=descriptor();assert ptr%8==0
    actual_descriptor=(ctypes.c_uint64*5).from_address(ptr-8)
    assert tuple(actual_descriptor)==(G,0,0,0,G)
    wrapper=BASE_NATIVE(a.wrapper)
    if a.negative:
        # Actual dishonest native acquisition must falsely report a token
        # without installing its lock; reject the resulting owner state.
        root=(ctypes.c_uint64*5)(G,0,0,0,G);rp=ctypes.addressof(root)+8
        token=lock(rp,24,wrapper.state_ptr,wrapper.capacity,0,0)
        assert token>>52==0 and token!=0 and root[1]!=token
        (a.output/"summary.json").write_text(json.dumps({"status":"REFUSED","actual_false_acquire":True,"owner_lock_did_not_publish":True})+"\n");return
    counters={"native_original_calls":0,"wrapped_calls":0};digest=hashlib.sha256()
    class DualNative(BASE_NATIVE):
        def __init__(self,library,capacity=8256):
            super().__init__(library,capacity);self.reference=BASE_NATIVE(a.original,capacity)
        def call(self,command,*,raw=None,reply_len=16):
            before=bytes(self.state_storage);ctypes.memmove(ctypes.addressof(self.reference.state_storage),before,len(before))
            expected=self.reference.call(command,raw=raw,reply_len=reply_len)
            got=super().call(command,raw=raw,reply_len=reply_len)
            assert got==expected and bytes(self.state_storage)==bytes(self.reference.state_storage),"actual original native/opt-in wrapper mismatch"
            assert actual_descriptor[1]&1023==0 and actual_descriptor[2]==actual_descriptor[3]==0 and actual_descriptor[0]==actual_descriptor[4]==G
            counters["native_original_calls"]+=1;counters["wrapped_calls"]+=1
            digest.update(struct.pack("<2Q",*got));digest.update(self.snapshot())
            return got
    original_tests.Native=DualNative
    campaign=original_tests.Campaign(a.wrapper)
    for method in METHODS:getattr(campaign,method)()
    # Explicit wrapper BUSY and no original-state/reply writes with held lease.
    n=BASE_NATIVE(a.wrapper);r=BASE_NATIVE(a.original)
    assert n.call((0,128,0x800000,2))==r.call((0,128,0x800000,2))
    token=lock(ptr,24,n.state_ptr,n.capacity,0,0);assert token>>52==0 and token!=0
    raw=struct.pack("<4Q",1,1,0,0)
    request=ctypes.create_string_buffer(raw);reply=ctypes.create_string_buffer(b"\x5a"*16)
    state=n.snapshot();owner_before=tuple(actual_descriptor)
    status=n.entry(request,32,reply,16,n.state_ptr,n.capacity)
    assert status==0x80000007 and reply.raw==b"\x5a"*16+b"\0" and n.snapshot()==state and tuple(actual_descriptor)==owner_before
    assert lock(ptr,24,n.state_ptr,n.capacity,1,token)==0
    assert n.call((1,1,0,0))==r.call((1,1,0,0)) and n.snapshot()==r.snapshot()
    controls=[]
    root=(ctypes.c_uint64*5)(G,0,0,0,G);rp=ctypes.addressof(root)+8
    state_ptr=n.state_ptr;length=n.capacity
    def refuse(label,*args,code):
        before=tuple(root);assert lock(*args)==STATUS(code),label;assert tuple(root)==before,label;controls.append(label)
    token=lock(rp,24,state_ptr,length,0,7)
    assert token==((1<<10)|(8<<1)|1) and tuple(root)==(G,token,state_ptr,length,G)
    refuse("competing_cpu",rp,24,state_ptr,length,0,8,code=7)
    refuse("wrong_token",rp,24,state_ptr,length,1,token+2,code=9)
    refuse("wrong_state_pointer",rp,24,state_ptr+1,length,1,token,code=9)
    refuse("wrong_state_extent",rp,24,state_ptr,length-1,1,token,code=9)
    assert lock(rp,24,state_ptr,length,1,token)==0 and tuple(root)==(G,1024,0,0,G)
    second=lock(rp,24,state_ptr,length,0,7);assert second==token+1024
    refuse("stale_release_same_cpu_same_state",rp,24,state_ptr,length,1,token,code=9)
    assert lock(rp,24,state_ptr,length,1,second)==0 and tuple(root)==(G,2048,0,0,G)
    refuse("bad_len",rp,23,state_ptr,length,0,0,code=4)
    refuse("bad_alignment",rp+1,24,state_ptr,length,0,0,code=4)
    refuse("bad_op",rp,24,state_ptr,length,2,0,code=2)
    refuse("bad_cpu_id",rp,24,state_ptr,length,0,256,code=2)
    refuse("idle_token",rp,24,state_ptr,length,1,2048,code=2)
    root[1]=2;refuse("corrupt_idle_low_bits",rp,24,state_ptr,length,0,0,code=4)
    root[1]=((1<<42)-1)<<10;refuse("generation_exhausted",rp,24,state_ptr,length,0,0,code=8)
    root[1]=0;root[2]=state_ptr
    assert lock(rp,24,state_ptr,length,0,0)==STATUS(4) and root[1]==1027 and root[2]==state_ptr and root[3]==0
    controls.append("corrupt_idle_registry_failstop")
    result={"status":"PASS","campaign_commands":campaign.commands,"all_original_campaign_cases":campaign.cases,"original_campaign_methods":list(METHODS),"exact_dual_native_calls":counters,"comparison_sha256":digest.hexdigest(),"wrapper_busy_same_request_retry":True,"new_owner_controls":controls,"full_linux_acceptance":"HOLD"}
    (a.output/"summary.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n");print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
