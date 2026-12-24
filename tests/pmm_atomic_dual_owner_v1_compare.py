#!/usr/bin/env python3
"""Original native dual-claim, frozen byte model and atomic packed owner."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import struct
from collections import Counter
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_pmm_dual_claim import pair,model
MASK=(1<<52)-1
U64=(1<<64)-1
PAGE=4096
def load(path,args,restype):
    handle=ctypes.CDLL(str(path.resolve(strict=True)));f=handle.f0
    f.argtypes=args;f.restype=restype
    return f
def packed(bits,epoch):
    return bits|((8-(bits&255).bit_count())<<16)|((8-(bits>>8).bit_count())<<20)|(epoch<<24)
def unpack(word,b0,b1,r0,r1):
    bits=word&65535
    expected=packed(bits,word>>24)
    assert expected==word
    return pair(bits&255,bits>>8,r0,r1,b0,b1)
def actual_original(fn,request,state):
    req=ctypes.create_string_buffer(b"A"*16+request+b"B"*16)
    rep=ctypes.create_string_buffer(b"C"*16+b"z"*32+b"D"*16)
    sta=ctypes.create_string_buffer(b"E"*16+state+b"F"*16)
    raw_r=bytes(req)
    rc=fn(ctypes.addressof(req)+16,len(request),ctypes.addressof(rep)+16,32,ctypes.addressof(sta)+16,len(state))
    assert bytes(req)==raw_r and bytes(rep)[:16]==b"C"*16 and bytes(rep)[32:48]==b"z"*16 and bytes(rep)[48:64]==b"D"*16
    assert bytes(sta)[:16]==b"E"*16 and bytes(sta)[146:162]==b"F"*16
    status,value=struct.unpack_from("<QQ",bytes(rep),16)
    assert status==rc
    return status,value,bytes(sta)[16:146]
def guarded(bits,b0,b1,r0,r1,epoch):
    old=packed(bits,epoch)
    root=(ctypes.c_uint64*6)(0x13579bdf2468ace0,old,b0,b1,r0|(r1<<8),0xfedcba9876543210)
    return root,ctypes.addressof(root)+8
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--native",type=Path,required=True);p.add_argument("--original",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True);p.add_argument("--negative",action="store_true")
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    native=load(a.native,[ctypes.c_uint64]*4,ctypes.c_uint64)
    original=load(a.original,[ctypes.c_void_p,ctypes.c_uint64]*3,ctypes.c_uint32)
    def one(bits,b0,b1,r0,r1,op,address,epoch=0):
        root,ptr=guarded(bits,b0,b1,r0,r1,epoch);before=tuple(root)
        request=b"" if op==0 else struct.pack("<Q",address)
        state=pair(bits&255,bits>>8,r0,r1,b0,b1)
        old=actual_original(original,request,state)
        assert old==model(request,32,state),"original native mismatch"
        result=native(ptr,32,op,address);status=result>>52;value=result&MASK
        assert (status,value)==old[:2],("result",bits,op,address,(status,value),old[:2])
        assert tuple(root)[0]==before[0] and tuple(root)[2:]==before[2:],"owner config or guards changed"
        assert unpack(root[1],b0,b1,r0,r1)==old[2],"packed owner differs from original"
        assert root[1]>>24==epoch+(status==0)
        if status:assert tuple(root)==before
        return status,value,root[1]
    if a.negative:
        b0,b1=0x400000,0x600000
        root,ptr=guarded(0,b0,b1,0,0,0);before=tuple(root)
        state=pair(0,0,0,0,b0,b1)
        original_result=actual_original(original,b"",state)
        assert original_result==model(b"",32,state) and original_result[:2]==(0,b0)
        raw=native(ptr,32,0,0)
        assert raw==b0 and tuple(root)==before, "negative mutant must falsely return success without any state/epoch write"
        assert unpack(root[1],b0,b1,0,0)!=original_result[2] and root[1]>>24==0
        (a.output/"summary.json").write_text(json.dumps({"status":"REFUSED","actual_no_store_detected":True,"failure_class":"packed owner differs from original","false_success":True,"complete_owner_and_epoch_unchanged":True})+"\n");return
    c=Counter();digest=hashlib.sha256()
    def record(bits,b0,b1,r0,r1,op,address,epoch=0):
        status,value,after=one(bits,b0,b1,r0,r1,op,address,epoch)
        c[f"op{op}_status{status}"]+=1
        digest.update(struct.pack("<9Q",bits,b0,b1,r0,r1,op,address,epoch,after))
        digest.update(struct.pack("<2Q",status,value))
    b0,b1=0x400000,0x600000
    for bits in range(65536):
        record(bits,b0,b1,0,0,0,0)
        idx=((bits>>8)^bits)%16;addr=(b0 if idx<8 else b1)+(idx&7)*PAGE
        record(bits,b0,b1,0,0,1,addr)
    rng=random.Random(0x41544f4d4943)
    for i in range(1024):
        r0=rng.randrange(9);r1=rng.randrange(9)
        bits=rng.getrandbits(16)|((1<<r0)-1)|(((1<<r1)-1)<<8)
        b0,b1=((0,(1<<52)-32768) if i%3==0 else (0x900000,0x600000) if i%3==1 else (0x400000,0x600000))
        record(bits,b0,b1,r0,r1,0,0,i)
        for idx in range(16):
            addr=(b0 if idx<8 else b1)+(idx&7)*PAGE
            record(bits,b0,b1,r0,r1,1,addr,i)
        record(bits,b0,b1,r0,r1,1,b0+1,i)
        record(bits,b0,b1,r0,r1,1,U64,i)
    # Incompatible raw owner envelope, configuration and epoch are explicit new controls.
    controls=[]
    def reject(label,root,ptr,extent,op,addr,expected):
        before=tuple(root);assert native(ptr,extent,op,addr)==expected<<52,label;assert tuple(root)==before,label;controls.append(label)
    root,ptr=guarded(0,0x400000,0x600000,0,0,0)
    reject("bad_length",root,ptr,31,0,0,4);reject("bad_length_before_operation",root,ptr,31,2,0,4);reject("unaligned_pointer",root,ptr+1,32,0,0,4)
    reject("null_pointer",root,0,32,0,0,4);reject("wrap_pointer",root,U64-7,32,0,0,4)
    reject("bad_operation",root,ptr,32,2,0,2);reject("claim_noncanonical_address",root,ptr,32,0,1,2)
    root[1]^=1<<16;reject("count_mismatch",root,ptr,32,0,0,4);reject("bad_state_before_bad_release",root,ptr,32,1,U64,4)
    root[1]=packed(0,0);root[4]=1;reject("reserved_bit_missing",root,ptr,32,0,0,4)
    root[4]=9;reject("reserved_prefix_invalid",root,ptr,32,0,0,4)
    root[4]=0;root[3]=root[2]+4096;reject("overlapping_zone",root,ptr,32,0,0,4)
    root[3]=1<<52;reject("physical_limit",root,ptr,32,0,0,4)
    root[3]=0x600000;root[1]=packed(0,(1<<40)-1);reject("epoch_exhaustion",root,ptr,32,0,0,8)
    root[1]=packed(65535,(1<<40)-1);reject("no_space_before_epoch",root,ptr,32,0,0,5)
    root[1]=packed(0,(1<<40)-1);reject("double_free_before_epoch",root,ptr,32,1,0x400000,6)
    result={"status":"PASS","original_native_calls":sum(c.values()),"atomic_native_differential_calls":sum(c.values()),"python_reference_calls":sum(c.values()),"counts":dict(c),"exact_comparison_sha256":digest.hexdigest(),"adapter_refusals":controls,"new_control_calls":len(controls),"full_linux_acceptance":"HOLD"}
    (a.output/"summary.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n");print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
