#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent typed ext2 seek model. No native execution.
Linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d:
fs/ext2/file.c, fs/ext2/super.c, fs/read_write.c.
"""
from __future__ import annotations
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_regular_fd_stat_owner_v1_reference as previous
owner=previous.owner
MASK,CONTEXT,OUTPUT=previous.MASK,previous.CONTEXT,previous.OUTPUT
MAX_POSITION=(1<<63)-1
INIT,OPEN,DISPATCH,REGULAR_OPEN=previous.EXPORTS
EXPORTS=previous.EXPORTS
AdmissionError=previous.AdmissionError
regular_context=previous.regular_context
bound=previous.bound
def maximum_size(block_size):
    """Independent arithmetic transcription of Linux ext2_max_size."""
    assert block_size in (1024,2048,4096)
    entries=block_size//4
    available=((1<<32)-1)//(block_size//512)
    addressable=12+entries+entries*entries+entries*entries*entries
    overhead=3+2*entries+entries*entries
    if addressable+overhead<=available:data=addressable
    else:
        remainder=available-12-entries
        overhead=1
        if remainder<entries*entries:overhead+=1+(remainder+entries-1)//entries
        else:
            overhead+=1+entries;remainder-=entries*entries
            overhead+=1+(remainder+entries-1)//entries+(remainder+entries*entries-1)//(entries*entries)
        data=available-overhead
    return min(data*block_size,MAX_POSITION)
def position(offset,whence,cursor,eof,maximum):
    """Signed arbitrary-precision arithmetic, independently of HIA wrap."""
    assert all(type(x) is int for x in (offset,whence,cursor,eof,maximum))
    assert 0<=offset<=MASK and 0<=whence<=MASK
    assert 0<=cursor<=MAX_POSITION and 0<=eof<=MAX_POSITION and 0<=maximum<=MAX_POSITION
    whence &= 0xffffffff
    if whence>4:return -22
    signed=offset if offset<=MAX_POSITION else offset-(1<<64)
    if whence==1 and signed==0:return cursor
    if whence==0:target=signed
    elif whence==1:target=cursor+signed
    elif whence==2:target=eof+signed
    else:
        if signed<0 or signed>=eof:return -6
        target=signed if whence==3 else eof
    return target if 0<=target<=maximum else -22
def metadata_maximum(image,context,index):
    at=owner.ROWS+64*index
    superblock,_,_,size=previous.regular_inode(image,owner.get(context,at+24),type_errno=5)
    previous.previous.require(size==owner.get(context,at+32),5,"seek-bound-size")
    return maximum_size(superblock["block_size"])

def oracle(exported,image,before_context,before_output,*,linear_return=None,linear_payload=None):
    assert exported in EXPORTS
    fallback=lambda:previous.oracle(exported,image,before_context,before_output,
        linear_return=linear_return,linear_payload=linear_payload)
    if exported!=DISPATCH or len(before_context)!=CONTEXT or len(before_output)!=OUTPUT:return fallback()
    if not bound(before_context) or owner.get(before_context)!=8:return fallback()
    number=owner.get(before_context,24)&0xffffffff
    state=owner.decode(before_context[owner.STATE:owner.STATE+owner.STATE_BYTES])
    if number>=8 or not state["fd"][number][1]:return fallback()
    index=state["fd"][number][1]-1
    if owner.get(before_context,owner.ROWS+64*index)!=3:return fallback()
    origin=owner.get(before_context,40)&0xffffffff
    offset=owner.get(before_context,32);current=state["ofd"][index][2]
    if origin>4:return -22&MASK,before_context,before_output
    if origin==1 and offset==0:return current,before_context,before_output
    try:maximum=metadata_maximum(image,before_context,index)
    except AdmissionError as error:return -error.errno&MASK,before_context,before_output
    eof=owner.get(before_context,owner.ROWS+64*index+32)
    target=position(offset,origin,current,eof,maximum)
    if target<0:return target&MASK,before_context,before_output
    if target==current:return target,before_context,before_output
    if state["ofd"][index][0]==MASK:return -75&MASK,before_context,before_output
    state["ofd"][index][0]+=1;state["ofd"][index][2]=target
    raw=bytearray(before_context);owner.refresh(raw,state)
    assert bound(raw)
    return target,bytes(raw),before_output
def expected(row):
    return oracle(row["exported"],row["image"],row["context"],row["output"],
        linear_return=row.get("linear_return"),linear_payload=row.get("linear_payload"))
