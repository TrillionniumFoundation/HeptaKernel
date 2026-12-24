#!/usr/bin/env python3
"""Actual HIA lease lifecycle with independently modeled token/epoch and native core."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import struct
from collections import Counter
M=(1<<52)-1;E=(1<<40)-1;I=(1<<12)-1;U=(1<<64)-1;PAGE=4096
G0=0x13579bdf2468ace0;G1=0xfedcba9876543210
def bind(path,n):
    f=ctypes.CDLL(str(path.resolve(strict=True))).f0;f.argtypes=[ctypes.c_uint64]*n;f.restype=ctypes.c_uint64;return f
def pack(bits,epoch):
    return bits|((8-(bits&255).bit_count())<<16)|((8-(bits>>8).bit_count())<<20)|(epoch<<24)
def reserved(r0,r1):return ((1<<r0)-1)|(((1<<r1)-1)<<8)
def address(idx,b0,b1):return (b0 if idx<8 else b1)+(idx&7)*PAGE
def fresh(b0=0x400000,b1=0x600000,r0=2,r1=1,inc=1,epoch=0,occupied=()):
    mask=reserved(r0,r1);tokens=[0]*16
    for idx,t in occupied:mask|=1<<idx;tokens[idx]=t
    return [G0,0,pack(mask,epoch),b0,b1,r0|(r1<<8),inc,*tokens,G1]
def model(root,op,addr,tok,cancel):
    old=list(root);lock,word,b0,b1,cfg,inc=root[1:7];tokens=root[7:23]
    if op not in (0,1,2,3) or cancel not in (0,1) or tok>M or (op in (0,1,3) and not tok) or (op in (0,2,3) and addr) or (op==2 and tok):return 2<<52,old,None
    if cancel:return 10<<52,old,None
    if lock:return 7<<52,old,None
    r0=cfg&255;r1=cfg>>8
    if not(0<=r0<=8 and 0<=r1<=8 and 1<=inc<=I and b0%PAGE==b1%PAGE==0 and b0+8*PAGE<=1<<52 and b1+8*PAGE<=1<<52 and (b0+8*PAGE<=b1 or b1+8*PAGE<=b0)):return 4<<52,old,None
    res=reserved(r0,r1);bits=word&65535;epoch=word>>24
    if pack(bits,epoch)!=word or bits&res!=res:return 4<<52,old,None
    live=[i for i in range(16) if bits&(1<<i) and not res&(1<<i)]
    seen=set()
    for i,v in enumerate(tokens):
        if i in live:
            if not ((inc<<40)<v<=(inc<<40)|epoch) or v in seen:return 4<<52,old,None
            seen.add(v)
        elif v:return 4<<52,old,None
    if E-epoch<len(live):return 4<<52,old,None
    if op in (0,2):
        if E-epoch<len(live)+2:return 8<<52,old,None
        next_token=(inc<<40)|(epoch+1)
        if op==2:return next_token,old,None
        if tok!=next_token:return 9<<52,old,None
        if bits==65535:return 5<<52,old,(0,0,word)
        idx=next(i for i in range(16) if not bits&(1<<i))
        new=pack(bits|1<<idx,epoch+1);old[2]=new;old[7+idx]=tok
        return address(idx,b0,b1),old,(0,0,new)
    if op==1:
        indices=[i for i in range(16) if address(i,b0,b1)==addr]
        if not indices:return 6<<52,old,None
        idx=indices[0]
        if tokens[idx]!=tok:return 9<<52,old,None
        assert idx in live and epoch<E
        new=pack(bits&~(1<<idx),epoch+1);old[2]=new;old[7+idx]=0
        return addr,old,(1,addr,new)
    if live:return 7<<52,old,None
    if tok!=inc:return 9<<52,old,None
    if inc==I:return 8<<52,old,None
    old[2]=pack(bits,0);old[6]+=1
    return old[6],old,None
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--candidate",type=Path,required=True);p.add_argument("--core",type=Path,required=True);p.add_argument("--output",type=Path,required=True);p.add_argument("--negative",choices=["no-store","stale-release"],default=None);a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=False);f=bind(a.candidate,6);core=bind(a.core,4)
    calls=Counter();digest=hashlib.sha256()
    def one(root,op,addr,tok,cancel=0,extent=176,ptr_change=0,expected_status=None):
        raw_before=list(root);native=(ctypes.c_uint64*24)(*root);ptr=ctypes.addressof(native)+8
        if extent!=176 or ptr_change:
            expected=4<<52;after=raw_before;core_case=None
        else:expected,after,core_case=model(root,op,addr,tok,cancel)
        if expected_status is not None:assert expected>>52==expected_status
        actual=f(ptr+ptr_change,extent,op,addr,tok,cancel)
        assert actual==expected,("result",op,addr,tok,cancel,actual,expected)
        assert list(native)==after,("state",op,addr,tok,cancel)
        if core_case is not None:
            core_op,core_addr,newword=core_case
            croot=(ctypes.c_uint64*4)(*raw_before[2:6])
            observed=core(ctypes.addressof(croot),32,core_op,core_addr)
            assert observed==expected and croot[0]==newword and list(croot)[1:]==raw_before[3:6]
            calls["core_differential"]+=1
        calls[f"op{op}_status{actual>>52}"]+=1;calls["candidate_calls"]+=1
        digest.update(struct.pack("<24Q",*raw_before));digest.update(struct.pack("<5Q",op,addr,tok,cancel,actual));digest.update(struct.pack("<24Q",*after))
        return actual,after
    if a.negative:
        root=fresh(r0=0,r1=0)
        if a.negative=="no-store":
            token=(1<<40)|1;expected,after,_=model(root,0,0,token,0);m=(ctypes.c_uint64*24)(*root)
            actual=f(ctypes.addressof(m)+8,176,0,0,token,0)
            assert actual==expected and list(m)!=after and m[2]==after[2] and m[7]==0
        else:
            root=fresh(r0=0,r1=0,epoch=1,occupied=[(0,(1<<40)|1)])
            expected,after,_=model(root,1,root[3],(1<<40)|2,0);m=(ctypes.c_uint64*24)(*root)
            actual=f(ctypes.addressof(m)+8,176,1,root[3],(1<<40)|2,0)
            assert expected==9<<52 and list(m)!=after and m[2]!=root[2]
        (a.output/"summary.json").write_text(json.dumps({"status":"REFUSED","mutation":a.negative,"actual_bad_state_detected":True})+"\n");return
    root=fresh(r0=0,r1=0)
    token,root=one(root,2,0,0);same,root=one(root,2,0,0);assert same==token
    addr,root=one(root,0,0,token);_,root=one(root,0,0,same,expected_status=9)
    _,root=one(root,1,addr,token+1,expected_status=9)
    _,root=one(root,1,addr,token,1,expected_status=10)
    _,root=one(root,1,addr,token)
    newtoken,root=one(root,2,0,0);newaddr,root=one(root,0,0,newtoken);assert newaddr==addr and newtoken!=token
    _,root=one(root,1,addr,token,expected_status=9);_,root=one(root,3,0,root[6],expected_status=7)
    _,root=one(root,1,addr,newtoken);inc,root=one(root,3,0,root[6]);assert inc==2
    nexttoken,root=one(root,2,0,0);assert nexttoken>>40==2 and nexttoken not in (token,newtoken)
    newaddr,root=one(root,0,0,nexttoken);_,root=one(root,1,newaddr,newtoken,expected_status=9);_,root=one(root,1,newaddr,nexttoken)
    near=fresh(inc=7,epoch=E-2,occupied=[(2,(7<<40)|11),(9,(7<<40)|12)])
    _,near=one(near,2,0,0,expected_status=8);_,near=one(near,0,0,(7<<40)|(E-1),expected_status=8)
    _,near=one(near,1,address(2,near[3],near[4]),near[9]);_,near=one(near,1,address(9,near[3],near[4]),near[16]);assert near[2]>>24==E
    _,near=one(near,3,0,7);assert near[6]==8 and near[2]>>24==0
    tk,near=one(near,2,0,0);ad,near=one(near,0,0,tk);_,near=one(near,1,ad,(7<<40)|11,expected_status=9);_,near=one(near,1,ad,tk)
    last=fresh(inc=I,epoch=E);_,last=one(last,3,0,I,expected_status=8)
    controls=[]
    def control(label,root,op=2,addr=0,tok=0,cancel=0,extent=176,ptr_change=0,expected_status=4):
        one(root,op,addr,tok,cancel,extent,ptr_change,expected_status);controls.append(label)
    base=fresh()
    control("extent",base,extent=175);control("alignment",base,ptr_change=1)
    control("bad_op",base,op=4,expected_status=2);control("cancel_flag",base,cancel=2,expected_status=2)
    lock=base.copy();lock[1]=1;control("busy_lock",lock,expected_status=7)
    control("pre_cancel_before_lock",lock,cancel=1,expected_status=10)
    x=base.copy();x[2]^=1<<16;control("count_mismatch",x)
    x=base.copy();x[6]=0;control("invalid_incarnation",x)
    x=base.copy();x[4]=x[3]+PAGE;control("overlap",x)
    x=base.copy();x[7]=1;control("reserved_token",x)
    x=base.copy();x[10]=1;control("free_token",x)
    x=fresh(inc=2,epoch=5,occupied=[(2,(1<<40)|1)]);control("wrong_incarnation",x)
    x=fresh(inc=2,epoch=5,occupied=[(2,(2<<40)|6)]);control("future_epoch_token",x)
    x=fresh(inc=2,epoch=5,occupied=[(2,(2<<40)|1),(3,(2<<40)|1)]);control("duplicate_token",x)
    x=fresh(inc=2,epoch=E,occupied=[(2,(2<<40)|1)]);control("undrainable_epoch",x)
    rng=random.Random(0x4c45415345504d4d)
    for world in range(32):
        r0,r1=rng.randrange(9),rng.randrange(9)
        root=fresh(r0=r0,r1=r1,b0=0 if world%2 else 0x900000,b1=(1<<52)-32768 if world%2 else 0x600000)
        stale=[]
        for _ in range(256):
            live=[i for i in range(16) if root[7+i]]
            choice=rng.randrange(7)
            if choice in (0,1,2):
                tok,root=one(root,2,0,0)
                if tok>>52:continue
                _,root=one(root,0,0,tok,int(choice==2 and rng.randrange(2)==0))
            elif choice==3 and live:
                idx=rng.choice(live);t=root[7+idx];ad=address(idx,root[3],root[4]);stale.append((ad,t));_,root=one(root,1,ad,t)
            elif choice==4 and stale:
                ad,t=rng.choice(stale);_,root=one(root,1,ad,t)
            elif choice==5:
                _,root=one(root,3,0,root[6])
            else:
                _,root=one(root,2,0,0,1)
        for idx in range(16):
            if root[7+idx]:_,root=one(root,1,address(idx,root[3],root[4]),root[7+idx])
        _,root=one(root,3,0,root[6])
    report={"status":"PASS","actual_calls":dict(calls),"comparison_sha256":digest.hexdigest(),"new_contract_controls":controls,"stale_reissue_credential_refused":True,"near_epoch_drain_and_recovery":True,"cancel_no_mutation":True,"full_linux_acceptance":"HOLD"}
    (a.output/"summary.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n");print(json.dumps(report,sort_keys=True))
if __name__=="__main__":main()
