#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary byte relation; no actual PTE or lease mutation."""
from __future__ import annotations
import struct
import directory_workspace327_lease_reference as lease
import default_task_domain_usercopy_plan_v1_reference as vm
MASK=(1<<64)-1
TOTAL=352896
LC,LS,CFG,C,A,R,B=128,256,(512,576),(640,123520),(246400,270976),(295552,320128),(344704,348800)
def word(p,at):return struct.unpack_from('<Q',p,at)[0]
def words(p,at,n):return struct.unpack_from('<'+'Q'*n,p,at)
def magic(t):return int.from_bytes(t.encode(),'little')
def extent(a,size,mask,floor,end):
    return floor<=a<a+size<=end and not a&mask
def geometry(p):
    lc=p[LC:LS];ls=p[LS:512];end=word(lc,16)
    regions=[(word(ls,40),128,7,0x400000),(word(lc,104),256,63,0x400000)]
    regions += [(word(lc,i*8),24576,4095,0x400000) for i in range(3,7)]
    regions += [(word(lc,56),24640,7,0x400000)]
    regions += [(word(p,i),122880,4095,0x100000) for i in (40,48)]
    regions += [(word(p,i),4096,4095,0x400000) for i in (56,64)]
    return all(extent(a,n,m,f,end) for a,n,m,f in regions) and all(
        a+n<=b or b+m<=a for i,(a,n,_,_) in enumerate(regions) for b,m,_,_ in regions[i+1:])
def header(p):
    h=words(p,0,16);lc=words(p,LC,16);ls=words(p,LS,16)
    _,_,_,token,slot,*_=h
    if h[:3]!=(magic('HKDBW001'),1,TOTAL) or h[13:]!=(0,0,0):return False
    fixed={0:magic('HKD327C1'),1:1,8:0x620000,9:1339392,10:1336192,11:0x61f000,12:0x767000,14:0,15:0}
    if any(lc[i]!=n for i,n in fixed.items()):return False
    if ls!=(magic('HKD327L1'),1,256,0x620000,1339392,ls[5],327,2,token,0,0,0,0,0,0,0):return False
    if p[LS+128:LS+256]!=p[LC:LS] or slot>1 or token>MASK-4 or token&3!=slot*2+1:return False
    return lc[2]<=0x5de000 and lc[2]%4096==0 and geometry(p)
def bank_monotone(actual,reference):
    return all(lease._same_current(a,e,2560+i) for i,(a,e) in enumerate(zip(words(actual,0,512),words(reference,0,512),strict=True)))
def current_domain(p,slot):
    cfg,ctx,actual,reference,bank=(p[CFG[slot]:CFG[slot]+64],p[C[slot]:C[slot]+122880],
      p[A[slot]:A[slot]+24576],p[R[slot]:R[slot]+24576],p[B[slot]:B[slot]+4096])
    gen=word(p,72+8*slot);active=word(p,88+8*slot);addr=word(p,40+8*slot);root=word(p,LC+8*(3+slot))
    if (word(cfg,0),word(cfg,24),word(cfg,48),word(cfg,56))!=(1,root,addr,slot):return False
    if ctx[57344:57408]!=cfg:return False
    fields={0:magic('HKDVMC01'),32:root,64:addr,256:magic('HKDVMS01'),264:1,272:gen,280:active,8208:gen,
            40960:magic('HKDDOM01'),40976:slot}
    if any(word(ctx,i)!=x for i,x in fields.items()):return False
    if not 1<=gen<=MASK or active!=(gen-1)&1:return False
    expected=0 if gen==1 else (addr+32768+4096*active)|7
    if word(reference,2049*8)!=expected:return False
    for i,offset,flags in lease.PARENTS:
        if word(reference,i*8)&~32!=(root+offset)|flags:return False
    if not lease._table(actual,reference,root):return False
    start=32768+4096*active
    return bank_monotone(ctx[start:start+4096],bank)
def witness(p):
    if len(p)!=TOTAL or not header(p):return -22&MASK
    if not all(current_domain(p,i) for i in range(2)):return -5&MASK
    return 0
def context(p,slot):
    if len(p)!=TOTAL or slot not in (0,1):return -22&MASK
    return vm.admission(p[CFG[slot]:CFG[slot]+64],p[C[slot]:C[slot]+122880])[0]
def monotone(a,b,count,exempt=None,leaf=False):
    return all(i==exempt or lease._same_current(new,old,2560+i if leaf else i)
        for i,(old,new) in enumerate(zip(words(a,0,count),words(b,0,count),strict=True)))
def transition(before,after):
    for p in (before,after):
        status=witness(p)
        if status:return status
    h=words(before,0,16);n=words(after,0,16);slot=h[4];other=1-slot
    if h[9+slot]==MASK or n[9+slot]!=h[9+slot]+1 or n[11+slot]!=h[11+slot]^1:return -5&MASK
    if any(h[i]!=n[i] for i in range(16) if i not in (9+slot,11+slot)):return -5&MASK
    if before[LC:C[0]]!=after[LC:C[0]]:return -5&MASK
    checks=((C[other],122880),(B[other],4096),(R[other],24576),(C[slot]+40960,122880-40960),
        (R[slot],2049*8),(R[slot]+2050*8,(3072-2050)*8))
    if any(before[o:o+l]!=after[o:o+l] for o,l in checks):return -5&MASK
    if not all(monotone(before[A[i]:A[i]+24576],after[A[i]:A[i]+24576],3072,2049 if i==slot else None) for i in (0,1)):
        return -5&MASK
    oldbank=C[slot]+32768+4096*h[11+slot]
    if not monotone(before[oldbank:oldbank+4096],after[oldbank:oldbank+4096],512,leaf=True):return -5&MASK
    return 0
