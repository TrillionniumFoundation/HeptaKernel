#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Golden seek boundaries and retained ordinary lifecycle models."""
from __future__ import annotations
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_regular_fd_seek_owner_v1_reference as reference
import ext2_regular_fd_stat_owner_v1_cases as previous_cases
owner=reference.owner
MASK,CONTEXT,OUTPUT=reference.MASK,reference.CONTEXT,reference.OUTPUT
INIT,OPEN,DISPATCH,REGULAR_OPEN=reference.EXPORTS
MAX_POSITION=reference.MAX_POSITION
def case(name,fixture,offset,origin,wanted,*,cursor=7,generation=None,context=None,image=None,fd=None,nr=8):
    if context is None:
        context,descriptor=reference.regular_context(fixture["image"],fixture["inode"],cursor=cursor,generation=generation)
    else:descriptor=0
    if fd is None:fd=descriptor
    request=owner.request(context,nr=nr,fd=fd,argument=offset&MASK,count=origin&MASK)
    row=previous_cases.case(name,fixture,context=request,image=image,result=wanted&MASK)
    row["seek_v1_case"]=True
    return row
def check_case(row):
    result,after,output=reference.expected(row)
    assert result==row["expected_return"],(row["name"],result,row["expected_return"])
    assert output==row["output"],row["name"]
    before=row["context"]
    if result>=1<<63:
        assert after==before,row["name"]
        return result,after,output
    state=owner.decode(before[owner.STATE:owner.STATE+owner.STATE_BYTES])
    index=state["fd"][owner.get(before,24)&0xffffffff][1]-1
    old=state["ofd"][index]
    if result==old[2]:assert after==before,row["name"]
    else:
        assert old[0]<MASK
        got=owner.decode(after[owner.STATE:owner.STATE+owner.STATE_BYTES])
        assert got["ofd"][index][0]==old[0]+1 and got["ofd"][index][2]==result
        assert got["fd"]==state["fd"] and got["flags"]==state["flags"] and got["inodes"]==state["inodes"]
        assert reference.bound(after)
        masked=bytearray(after)
        starts=(owner.STATE+384+48*index,owner.STATE+400+48*index,
                owner.ROWS+8+64*index,owner.MIRROR+384+48*index,owner.MIRROR+400+48*index)
        for start in starts:masked[start:start+8]=before[start:start+8]
        assert bytes(masked)==before,row["name"]
    return result,after,output
def legacy_cases():
    excluded=0
    for row in previous_cases.selected_cases():
        name=row["name"]
        if name.startswith("kind3-seek-") or name=="kind3-terminal-seek-refused-before-generation":
            excluded+=1;continue
        assert reference.expected(row)==previous_cases.check_case(row),name
        yield row
    assert excluded==8

def selected_cases():
    for block in (1024,2048,4096):
        fixture=previous_cases.regular_image(513,block_size=block)
        maximum=reference.maximum_size(block)
        context,_=reference.regular_context(fixture["image"],fixture["inode"],cursor=7)
        vectors=(
          ("set-zero",0,0,0),("set-max",maximum,0,maximum),("set-over",maximum+1,0,-22),
          ("set-negative",-1,0,-22),("set-signbit",1<<63,0,-22),
          ("cur-query",0,1,7),("cur-plus",1,1,8),("cur-zero",-7,1,0),("cur-negative",-8,1,-22),
          ("cur-max",maximum-7,1,maximum),("cur-over",maximum-6,1,-22),
          ("cur-positive-wrap",MAX_POSITION,1,-22),("cur-minimum",1<<63,1,-22),
          ("cur-full64",1<<32,1,(1<<32)+7),
          ("end-eof",0,2,513),("end-zero",-513,2,0),("end-negative",-514,2,-22),
          ("end-max",maximum-513,2,maximum),("end-over",maximum-512,2,-22),
          ("data-zero",0,3,0),("data-last",512,3,512),("data-eof",513,3,-6),("data-negative",-1,3,-6),
          ("hole-zero",0,4,513),("hole-last",512,4,513),("hole-eof",513,4,-6),("hole-negative",-1,4,-6),
          ("whence-high-set",17,(1<<32),17),("whence-high-data",19,(1<<32)|3,19),
          ("whence-invalid",0,5,-22),("whence-negative",0,MASK,-22))
        for name,offset,origin,wanted in vectors:
            yield case("%d-%s"%(block,name),fixture,offset,origin,wanted,context=context)
        empty=previous_cases.regular_image(0,block_size=block)
        for offset,origin,wanted in ((0,0,0),(0,2,0),(0,3,-6),(0,4,-6),(-1,3,-6),(-1,4,-6)):
            yield case("%d-empty-%d-%d"%(block,offset,origin),empty,offset,origin,wanted,cursor=0)
        huge=previous_cases.regular_image(MAX_POSITION,block_size=block)
        for name,offset,origin,wanted in (
          ("end-zero",-MAX_POSITION,2,0),("end-max",maximum-MAX_POSITION,2,maximum),
          ("end-too-large",0,2,-22),("data-max",maximum,3,maximum),
          ("data-over",maximum+1,3,-22),("hole-too-large",0,4,-22)):
            yield case("%d-huge-%s"%(block,name),huge,offset,origin,wanted,cursor=0)
    fixture=previous_cases.regular_image()
    for name,offset,origin,wanted in (
       ("terminal-query",0,1,7),("terminal-noop",7,0,7),("terminal-end-noop",-506,2,7),
       ("terminal-change",8,0,-75),("terminal-range",-1,0,-22),
       ("terminal-data-eof",513,3,-6),("terminal-hole",0,4,-75)):
        yield case(name,fixture,offset,origin,wanted,generation=MASK)
    yield case("generation-last-transition",fixture,8,0,8,generation=MASK-1)
    yield case("query-current-above-filesystem-limit",fixture,0,1,MAX_POSITION,cursor=MAX_POSITION,image=b"")
    yield case("above-limit-cursor-reset",fixture,0,0,0,cursor=MAX_POSITION)
    yield case("above-limit-cursor-relative-zero",fixture,-MAX_POSITION,1,0,cursor=MAX_POSITION)
    yield case("above-limit-cursor-relative-overflow",fixture,1,1,-22,cursor=MAX_POSITION)

    yield case("query-no-image",fixture,0,1,7,image=b"")
    yield case("invalid-origin-before-image",fixture,0,5,-22,image=b"")
    yield case("missing-fd-before-origin-image",fixture,0,5,-9,image=b"",fd=8)
    yield case("low32-fd",fixture,9,0,9,fd=1<<32)
    yield case("full-number-no-low32-fallback",fixture,0,5,-38,image=b"",fd=MASK,nr=(1<<32)|8)
    yield case("short-image",fixture,0,0,-5,image=b"")
    yield case("negative-offset-still-admits-image-first",fixture,-1,0,-5,image=b"")
    at=fixture["inode_at"];patch=previous_cases.patched
    for name,image,wanted in (
       ("bad-magic",patch(fixture["image"],1080,0,2),-5),
       ("unsupported-block-profile",patch(fixture["image"],1048,3),-95),
       ("changed-bound-size",patch(fixture["image"],at+4,514),-5),
       ("changed-bound-kind",patch(fixture["image"],at,0o040750,2),-5)):
        yield case(name,fixture,0,0,wanted,image=image)

def lifecycle_traces():
    fixture=previous_cases.regular_image()
    yield from _trace("regular-seek-alias-reuse",fixture,(),[
     (INIT,0,0,0,0,0),(REGULAR_OPEN,0,2,524288,0,0),(DISPATCH,32,0,0,0,1),
     (DISPATCH,8,0,17,0,17),(DISPATCH,8,1,0,1,17),(DISPATCH,8,1,-7,1,10),
     (DISPATCH,5,0,0,0,0),(DISPATCH,8,0,0,1,10),(DISPATCH,8,1,511,3,511),
     (DISPATCH,8,0,512,4,513),(DISPATCH,8,1,-1,2,512),(DISPATCH,8,0,-1,0,-22),
     (DISPATCH,8,1,513,3,-6),(REGULAR_OPEN,0,2,0,0,2),(DISPATCH,8,2,0,1,0),
     (DISPATCH,33,0,2,0,2),(DISPATCH,8,2,0,1,512),(DISPATCH,3,0,0,0,0),
     (DISPATCH,3,1,0,0,0),(DISPATCH,8,2,0,1,512),(DISPATCH,3,2,0,0,0),
     (REGULAR_OPEN,0,2,0,0,0),(DISPATCH,8,0,0,1,0),(DISPATCH,5,0,0,0,0),
     (DISPATCH,3,0,0,0,0)])
    mixed=previous_cases.regular_image((1<<32)+513,groups=2,selected_group=1)
    yield from _trace("regular-seek-directory-memory-replacement",mixed,(dict(fd=5,mode=3),),[
     (INIT,0,0,0,0,0),(OPEN,0,2,65536,0,0),(REGULAR_OPEN,0,18,0,0,1),
     (DISPATCH,32,1,0,0,2),(DISPATCH,8,1,4097,0,4097),(DISPATCH,8,0,0,1,0),
     (DISPATCH,8,5,0,2,6),(DISPATCH,33,1,0,0,0),(DISPATCH,8,0,0,1,4097),
     (OPEN,0,2,65536,0,3),(DISPATCH,8,3,0,0,0),(DISPATCH,8,2,1,1,4098),
     (DISPATCH,8,0,0,1,4098),(DISPATCH,5,2,0,0,0),(DISPATCH,3,1,0,0,0),
     (DISPATCH,3,0,0,0,0),(DISPATCH,3,2,0,0,0),(DISPATCH,3,3,0,0,0),
     (REGULAR_OPEN,0,18,0,0,0),(DISPATCH,8,0,0,1,0),(DISPATCH,5,5,0,0,-95),
     (DISPATCH,8,5,0,1,6),(DISPATCH,3,0,0,0,0)])
def _trace(name,fixture,bindings,program):
    context=owner.context(owner.canonical(bindings));output=owner.poison(OUTPUT,211)
    image=fixture["image"];directory=fixture["records"][0]["directory"]
    for number,(exported,nr,fd,offset,origin,wanted) in enumerate(program):
        before=context
        request=owner.request(context,nr=nr,fd=fd,argument=offset&MASK,count=origin&MASK)
        result=reference.oracle(exported,image,request,output,linear_return=len(directory),linear_payload=directory)
        assert result[0]==wanted&MASK,(name,number,result[0],wanted)
        assert reference.bound(result[1])
        yield dict(name="%s-%02d"%(name,number),flow=name,exported=exported,
         image=image,before_context=before,context=request,output=output,
         linear_return=len(directory),linear_payload=directory,
         expected_return=result[0],expected_context=result[1],expected_output=result[2],
         origin="independent model continuous state; no native execution")
        context,output=result[1:]
