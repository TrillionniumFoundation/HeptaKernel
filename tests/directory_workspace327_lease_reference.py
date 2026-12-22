#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte relation for the privileged lease, with supplied hardware facts.

This model does not execute HIA, authenticate table provenance, observe CR3,
retire aliases, initialize RAM, or grant a real lease. Input tables and register
values are data. The caller supplies fully allocated backing for every root.
"""
import struct

MASK=(1<<64)-1
PAGE=4096
BASE,END,LENGTH,LOGICAL=0x620000,0x767000,1339392,1336192
CONFIG_MAGIC=int.from_bytes(b"HKD327C1","little")
STATE_MAGIC=int.from_bytes(b"HKD327L1","little")
CEILING=0x5de000
EINVALID,EBUSY,ESTALE,EIO,EOVERFLOW=(-22,-16,-11,-5,-75)
PARENTS=((0,4096,7),(256,4096,3),(512,8192,7),
         (513,16384,7),(1027,12288,7),(2048,20480,7))
REGION_SIZES=(128,256,24576,24576,24576,24576,24640)
REGION_MASKS=(7,63,4095,4095,4095,4095,7)
CLAIM=(3,1,1,0,LENGTH,BASE,LENGTH,1)

def word(raw,index):
    return struct.unpack_from("<Q",raw,index*8)[0]

def words(values):
    return struct.pack("<"+"Q"*len(values),*values)

def changed(raw,index,value):
    data=bytearray(raw)
    struct.pack_into("<Q",data,index*8,value)
    return bytes(data)

def _extent(base,size,mask,limit):
    return (0x400000<=base and base&mask==0 and
            base<base+size<=MASK and base+size<=limit)

def _geometry(config,caddr,saddr):
    if not _extent(caddr,128,7,CEILING) or not _extent(saddr,256,63,CEILING):
        return False
    fields=struct.unpack("<16Q",config[:128])
    exact={0:CONFIG_MAGIC,1:1,8:BASE,9:LENGTH,10:LOGICAL,
           11:0x61f000,12:END,13:saddr,14:0,15:0}
    if any(fields[i]!=value for i,value in exact.items()):
        return False
    limit=fields[2]
    if limit&4095 or limit>CEILING:
        return False
    regions=(caddr,saddr,*fields[3:8])
    if any(not _extent(a,n,m,limit)
           for a,n,m in zip(regions,REGION_SIZES,REGION_MASKS,strict=True)):
        return False
    return all(regions[i]+REGION_SIZES[i]<=regions[j] or
               regions[j]+REGION_SIZES[j]<=regions[i]
               for i in range(7) for j in range(i+1,7))

def _same_current(actual,expected,index):
    leaf=(1024<=index<1536 and bool(expected&128)) or 1536<=index<2048 or index>=2560
    mask=(MASK^(96 if leaf else 32)) if expected&1 else MASK
    return (actual&mask)==(expected&mask) and (actual|expected)==actual

def _table(actual,reference,root):
    for index,offset,flags in PARENTS:
        if word(actual,index)&(MASK^32)!=(root+offset)|flags:
            return False
    for index in range(3072):
        expected=word(reference,index)
        if 1568<=index<1895:
            if expected!=(BASE+(index-1568)*PAGE)|0x8000000000000003:
                return False
        elif index in (1567,1895) or 1552<=index<1557:
            if expected!=0:
                return False
        if not _same_current(word(actual,index),expected,index):
            return False
    return True

def _header(caddr):
    return [STATE_MAGIC,1,256,BASE,LENGTH,caddr,327,2,0,0,0,0,0,0,0,0]

def predict(config,state,tables,references,claim,*,config_address,state_address,
            expected,operation,cr3,cr0=0x80010001,cr4=32,efer=3328,rflags=2,
            cr3_after=None):
    """Return (full u64 status, complete state bytes, model-only detail)."""
    config,state,claim=bytes(config),bytes(state),bytes(claim)
    tables=tuple(bytes(x) for x in tables)
    references=tuple(bytes(x) for x in references)
    if len(config)<128 or len(state)<256 or len(claim)<24640:
        raise ValueError("fully allocated ordinary backing is required")
    if len(tables)!=2 or len(references)!=2 or any(len(x)<24576 for x in tables+references):
        raise ValueError("two complete table and reference images are required")
    values=(config_address,state_address,expected,operation,cr3,cr0,cr4,efer,rflags)
    if any(type(x) is not int or not 0<=x<=MASK for x in values):
        raise ValueError("register/address inputs are full u64 data")
    after=state
    detail={"model_only":True,"actual_privileged_calls":0,"actual_guest_executions":0,
            "phase":"operation","domain":None,"workspace_bytes_written":0}
    def finish(status,phase):
        detail["phase"]=phase
        detail["state_changed"]=after!=state
        if status and after!=state:
            raise AssertionError("refusal must preserve the entire state")
        if after[256:]!=state[256:]:
            raise AssertionError("allocation tail changed")
        return status&MASK,after,detail
    if operation>3:
        return finish(EINVALID,"operation")
    if rflags&512:
        return finish(EBUSY,"interrupts")
    if not _geometry(config,config_address,state_address):
        return finish(EINVALID,"geometry")
    if (cr0&0x80010001)!=0x80010001 or (cr4&135328)!=32 or (efer&3328)!=3328:
        return finish(EINVALID,"mode")
    roots=(word(config,3),word(config,4))
    if cr3 not in roots:
        return finish(ESTALE,"active-root")
    domain=roots.index(cr3)
    detail["domain"]=domain
    if not all(_table(actual,reference,root)
               for actual,reference,root in zip(tables,references,roots,strict=True)):
        return finish(EIO,"tables")
    if struct.unpack("<8Q",claim[:64])!=CLAIM:
        return finish(EIO,"claim-header")
    if cr3_after is not None:
        if type(cr3_after) is not int or not 0<=cr3_after<=MASK:
            raise ValueError("post-table CR3 must be full u64")
        if cr3_after!=roots[domain]:
            return finish(ESTALE,"active-root-recheck")
    if operation==0:
        if expected!=0:
            return finish(EINVALID,"init-expected")
        if any(state[:256]):
            return finish(EBUSY,"init-not-fresh")
        after=words(_header(config_address))+config[:128]+state[256:]
        return finish(0,"initialized")
    header=struct.unpack("<16Q",state[:128])
    expected_header=_header(config_address)
    if any(actual!=wanted for i,(actual,wanted) in enumerate(zip(header,expected_header,strict=True)) if i!=8):
        return finish(EIO,"state-header")
    if state[128:256]!=config[:128]:
        return finish(EIO,"config-snapshot")
    owner=2*domain+1
    if operation==1:
        if expected&3:
            return finish(EINVALID,"free-alignment")
        if expected>MASK-7:
            return finish(EOVERFLOW,"free-exhausted")
        wanted=expected|owner
    else:
        if expected&3!=owner:
            return finish(ESTALE,"held-owner")
        if expected>MASK-4:
            return finish(EOVERFLOW,"held-exhausted")
        wanted=expected if operation==2 else (expected&~3)+4
    if word(state,8)!=expected:
        return finish(ESTALE,"atomic-expected")
    after=changed(state,8,wanted)
    return finish(0,{1:"acquired",2:"checked",3:"released"}[operation])

def synthetic_fixture():
    """Pure relation fixture; this is not a qualified physical boot image."""
    caddr,saddr=0x400000,0x400080
    roots=(0x401000,0x407000)
    refs=(0x40d000,0x413000)
    claim_address=0x419000
    config=words([CONFIG_MAGIC,1,0x420000,*roots,*refs,claim_address,
                  BASE,LENGTH,LOGICAL,0x61f000,END,saddr,0,0])
    tables=[]
    for root in roots:
        values=[0]*3072
        for i in range(1024,1536):
            values[i]=((i-1024)*0x200000)|131
        for i,offset,flags in PARENTS:
            values[i]=(root+offset)|flags
        for i in range(1568,1895):
            values[i]=(BASE+(i-1568)*PAGE)|0x8000000000000003
        tables.append(words(values))
    claim=words(CLAIM)+bytes(24640-64)
    return {"config":config,"state":bytes(256)+b"tail-canary",
            "tables":tuple(tables),"references":tuple(tables),"claim":claim,
            "config_address":caddr,"state_address":saddr,"cr3":roots[0]}
