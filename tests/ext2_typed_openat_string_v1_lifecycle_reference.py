#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent parent-aware pathname and continuous descriptor-state goldens."""
from __future__ import annotations
import copy
import struct
import sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_typed_openat_v1_lifecycle as retained
import ext2_typed_openat_v2_reference as parents
import author_ext2_typed_openat_string_v1 as author
host,cases,reference,owner,dispatch=retained.host,retained.cases,retained.reference,retained.owner,retained.dispatch
INIT,OPENAT,DISPATCH=retained.INIT,author.EXPORT,retained.DISPATCH
EXPORTS=(INIT,OPENAT,DISPATCH)
ROOT_NAMES=retained.ROOT_NAMES
OPS={INIT:(0,1,3),OPENAT:(0,1,2),DISPATCH:(0,1,3)}
PARAMETER_CODES={INIT:[6,7,7],OPENAT:[6,7,6],DISPATCH:[6,7,7]}
BLOCK_SIZES=retained.BLOCK_SIZES
STEPS_PER_FLOW=77
RETAINED_STEPS_PER_FLOW=35
ADDED_STEPS_PER_FLOW=42
EXPECTED_CALLS=231
RETAINED_CALLS=105
ADDED_CALLS=126
EXPECTED_ENTRIES={INIT:3,OPENAT:69,DISPATCH:159}
MASK=reference.MASK
# Authored independently of serialized directory records and subject outputs.
PARENTS={2:2,3:2,4:3}
PINS={
 "tests/ext2_typed_openat_v1_lifecycle.py":(38365,"5afb35bbe3e6f1ae83eedcee3dcb2d4ea3fb5b5eba9b7501235151c8218c0f9c"),
 "tests/ext2_typed_openat_v2_reference.py":(6440,"cf54d3e1110fe6a950ef6a2d797effd12b8105583e2477ab77dbdcdd8eeb80db"),
 **host.MODEL_PINS,
}
initial_buffers=retained.initial_buffers
descriptors=retained.descriptors

def specs():
    return tuple(dict(name="retained-string-openat-"+str(size),block_size=size) for size in BLOCK_SIZES)

def plan():
    old=retained.plan()
    assert len(old)==RETAINED_STEPS_PER_FLOW
    prefix=tuple(dict(step,exported=OPENAT if step["exported"]==retained.OPENAT else step["exported"])
                 for step in old)
    def opened(name,path,result,*,descriptor=0,start=3,flags=0,error=None,captured_path=None):
        row=dict(name=name,exported=OPENAT,prefix=path,descriptor=descriptor,start=start,
                 flags=flags,error=error,result=result)
        if captured_path is not None:row["captured_path"]=captured_path
        return row
    def operation(name,number,descriptor,result,*,argument=MASK,count=0,offset=0):
        return dict(name=name,exported=DISPATCH,number=number,descriptor=descriptor,
                    argument=argument,count=count,offset=offset,result=result)
    extra=(
        opened("parent-open-nested",b"/dir/nested",0,descriptor=reference.AT_FDCWD,start=2,
               flags=reference.O_DIRECTORY|reference.O_CLOEXEC),
        operation("parent-dup-nested",32,0,1),
        operation("parent-close-nested-original",3,0,0),
        opened("parent-through-nested-alias",b"../leaf",0,descriptor=1,start=4),
        operation("parent-read-prefix",0,0,7,count=7),
        operation("parent-dup-file",32,0,2),
        operation("parent-read-shared",0,2,5,count=5),
        operation("parent-pread-preserves-cursor",17,0,4,count=4,offset=1),
        operation("parent-close-file-original",3,0,0),
        operation("parent-read-closed-file",0,0,-9,count=1),
        operation("parent-file-alias-continues",0,2,3,count=3),
        opened("parent-reuse-fd-and-ofd",b"../leaf",0,descriptor=1,start=4,flags=reference.O_CLOEXEC),
        operation("parent-reopened-cursor-zero",0,0,4,count=4),
        operation("parent-dup2-replaces-independent",33,2,0,argument=0),
        operation("parent-read-replaced-alias",0,0,2,count=2),
        operation("parent-close-file-alias",3,2,0),
        operation("parent-close-last-file",3,0,0),
        opened("parent-open-parent-directory",b"..",0,descriptor=1,start=4,
               flags=reference.O_DIRECTORY|reference.O_CLOEXEC),
        operation("parent-dup-parent-directory",32,0,2),
        operation("parent-close-parent-original",3,0,0),
        opened("parent-relative-through-parent-alias",b"leaf",0,descriptor=2,start=3),
        operation("parent-read-relative",0,0,6,count=6),
        operation("parent-close-relative-file",3,0,0),
        operation("parent-close-nested-alias",3,1,0),
        opened("parent-closed-nested-alias-refused",b"../leaf",-9,descriptor=1,start=4,error=9),
        opened("parent-open-root-via-parent",b"..",0,descriptor=2,start=3,flags=reference.O_DIRECTORY),
        opened("parent-multihop-from-root",b"dir/nested/../../file",1,descriptor=0,start=2),
        operation("parent-read-multihop",0,1,8,count=8),
        opened("parent-regular-dirfd-refused",b"..",-20,descriptor=1,start=5,error=20),
        opened("parent-empty-capture-refused",b"",-2,descriptor=2,start=3,error=2),
        opened("parent-no-nul-refused",b"/unused",-36,descriptor=2,start=3,error=36,
               captured_path=b"x"*reference.PATH_BYTES),
        opened("parent-ignored-suffix",b"../file",3,descriptor=2,start=3,
               captured_path=b"../file\0"+b"\xff"*(reference.PATH_BYTES-8)),
        operation("parent-read-ignored-suffix",0,3,5,count=5),
        operation("parent-close-suffix-file",3,3,0),
        operation("parent-close-multihop-file",3,1,0),
        operation("parent-close-root-directory",3,0,0),
        operation("parent-close-parent-alias",3,2,0),
        operation("parent-final-double-close",3,2,-9),
        opened("parent-final-reopen",b"/dir/nested/../leaf",0,descriptor=MASK,start=2),
        operation("parent-final-read-cursor-zero",0,0,3,count=3),
        operation("parent-final-close",3,0,0),
        operation("parent-final-read-closed",0,0,-9,count=1),
    )
    assert len(extra)==ADDED_STEPS_PER_FLOW
    result=prefix+extra
    assert len(result)==STEPS_PER_FLOW and len({s["name"] for s in result})==STEPS_PER_FLOW
    assert Counter(s["exported"] for s in result)=={INIT:1,OPENAT:23,DISPATCH:53}
    return result

def patches_for(step):
    exported=step["exported"]
    if exported==INIT:return ()
    if exported==OPENAT:
        words=(step["descriptor"],MASK,step["flags"],MASK)
        path=step["captured_path"] if "captured_path" in step else reference.captured(step["prefix"])
        assert type(path) is bytes and len(path)==reference.PATH_BYTES
        return ((1,0,struct.pack("<Q",257)),(1,24,struct.pack("<4Q",*words)),(2,0,path))
    assert exported==DISPATCH
    words=(step["descriptor"],step["argument"],step["count"])
    if step["number"] in (0,17):words+=(step["offset"],)
    return ((1,0,struct.pack("<Q",step["number"])),(1,24,struct.pack("<"+"Q"*len(words),*words)))

def apply_patches(before,patches,exported):
    assert len(before)==4 and exported in EXPORTS
    shape=[(index,at,len(data)) for index,at,data in patches]
    if exported==INIT:assert shape==[]
    elif exported==OPENAT:
        assert shape==[(1,0,8),(1,24,32),(2,0,reference.PATH_BYTES)]
        assert struct.unpack("<Q",patches[0][2])[0]==257
    else:
        assert len(patches)==2
        number=struct.unpack("<Q",patches[0][2])[0]
        assert number in (0,17,3,32,33)
        assert shape==[(1,0,8),(1,24,32 if number in (0,17) else 24)]
    after=list(before)
    for index,at,data in patches:
        assert type(data) is bytes and 0<=at<=len(after[index])-len(data)
        raw=bytearray(after[index]);raw[at:at+len(data)]=data;after[index]=bytes(raw)
    assert after[0]==before[0] and after[3]==before[3]
    assert after[1][8:24]==before[1][8:24] and after[1][56:]==before[1][56:]
    return tuple(after)

def expected_step(fixture,step,inputs):
    if step["exported"]!=OPENAT:
        return retained.expected_step(fixture,step,inputs)
    image,context,path,output=inputs
    targets={}
    if step["error"] is None:
        actual_start=2 if step["prefix"].startswith(b"/") or step["descriptor"]&0xffffffff==reference.AT_FDCWD else descriptors(context)[step["descriptor"]]["inode"]
        assert actual_start==step["start"],step["name"]
        inode,kind=parents.logical_target(fixture["nodes"],PARENTS,step["prefix"],step["start"])
        targets=dict(inode=inode,kind=kind)
    row=cases.row(step["name"],fixture,step["prefix"],before=context,path=path,
                  dirfd=step["descriptor"],flags=step["flags"],start=step["start"],
                  errno=step["error"],**targets)
    assert (row["image"],row["context"],row["path"])==(image,context,path)
    result,roots=cases.expected(row)
    parsed=parents.explain(image,context,path)
    assert (result,roots)==(parsed["code"],(image,parsed["context"],path)),step["name"]
    after=(*roots,output)
    fact={key:value for key,value in row["fact"].items() if key!="payload"}
    fact.update(authored_parent_edges=[[child,parent] for child,parent in sorted(PARENTS.items())],
                logical_start_inode=step["start"],raw_parent_parser_agrees=True)
    assert result==step["result"]&MASK,(step["name"],result,step["result"])
    assert tuple(map(len,inputs))==tuple(map(len,after))
    assert after[0]==image and after[2]==path and after[1][:128]==context[:128]
    assert dispatch.bound(after[1])
    return result,after,fact

def semantic_checks(step,before,after):
    rows=retained.semantic_checks(step,before,after)
    prior=descriptors(before[1])
    if step["result"]<0:
        if step["exported"]==OPENAT or step.get("number") in (0,17):
            assert after==before,step["name"]
        else:
            # The retained close dispatcher writes its reply/scratch on EBADF.
            # Its independent complete-buffer oracle still checks those bytes.
            assert after[1][owner.HEADER:owner.REPLY]==before[1][owner.HEADER:owner.REPLY]
            assert after[0]==before[0] and after[2:]==before[2:]
    elif step["exported"]==OPENAT:
        target=rows[step["result"]]
        assert target["live"] and not prior[step["result"]]["live"]
        assert target["fd_generation"]>prior[step["result"]]["fd_generation"]
        assert target["references"]==1 and target["cursor"]==0
        prior_state=owner.decode(before[1][owner.STATE:owner.STATE+owner.STATE_BYTES])
        assert target["generation"]>prior_state["ofd"][target["ofd"]][0]
        fd=step["descriptor"]
        if not step["prefix"].startswith(b"/") and fd&0xffffffff!=reference.AT_FDCWD:
            assert rows[fd]==prior[fd]
    elif step.get("number") in (32,33):
        source,target=rows[step["descriptor"]],rows[step["result"]]
        assert source["ofd"]==target["ofd"] and source["cursor"]==target["cursor"]
        assert source["generation"]==target["generation"] and target["cloexec"]==0
        assert target["fd_generation"]>prior[step["result"]]["fd_generation"]
    elif step.get("number")==0:
        source=prior[step["descriptor"]]
        assert rows[step["descriptor"]]["cursor"]==source["cursor"]+step["result"]
        assert all(r["cursor"]==source["cursor"]+step["result"] for r in rows
                   if r["live"] and r["ofd"]==source["ofd"])
    elif step.get("number")==17:
        assert after[1]==before[1]
    if step["name"] in ("parent-final-close","parent-final-read-closed"):
        assert not any(r["live"] for r in rows)
        assert after[1][owner.ROWS:owner.STATE]==bytes(owner.STATE-owner.ROWS)
    if step["name"]=="parent-through-nested-alias":
        assert rows[0]["inode"]==5 and rows[1]["inode"]==4 and rows[1]["references"]==1
    if step["name"]=="parent-open-parent-directory":
        assert rows[0]["kind"]==2 and rows[0]["inode"]==3
    if step["name"]=="parent-open-root-via-parent":
        assert rows[0]["kind"]==2 and rows[0]["inode"]==2
    return rows

def trace(spec):
    fixture=cases.fixture(spec["block_size"])
    state=initial_buffers(spec)
    for index,step in enumerate(plan(),1):
        before=state;patches=patches_for(step);inputs=apply_patches(before,patches,step["exported"])
        result,after,fact=expected_step(fixture,step,inputs)
        rows=semantic_checks(step,inputs,after)
        yield dict(flow=spec["name"],index=index,name=step["name"],exported=step["exported"],
                   before=before,inputs=inputs,patches=patches,expected_result=result,
                   expected_after=after,fact=fact,descriptors_after=rows)
        state=after

def retained_prefix():
    count=0
    for spec,old_spec in zip(specs(),retained.specs(),strict=True):
        assert initial_buffers(spec)==retained.initial_buffers(old_spec)
        for new,old in zip(trace(spec),retained.trace(old_spec)):
            assert new["index"]==old["index"]<=RETAINED_STEPS_PER_FLOW
            assert new["name"]==old["name"]
            for key in ("before","inputs","patches","expected_result","expected_after","descriptors_after"):
                assert new[key]==old[key],(spec["name"],old["name"],key)
            assert new["exported"]==(OPENAT if old["exported"]==retained.OPENAT else old["exported"])
            count+=1
    assert count==RETAINED_CALLS
    return dict(calls=count,steps_per_flow=RETAINED_STEPS_PER_FLOW,
                original_order_and_full_buffers_unchanged=True,
                sole_export_change=dict(before=retained.OPENAT,after=OPENAT),
                model_only=True,new_native_calls=0)

def model_summary():
    for name,wanted in PINS.items():
        raw=(ROOT/name).read_bytes();assert (len(raw),host.sha(raw))==wanted,name
    assert parents.previous is reference and dispatch.owner is owner
    assert retained.trace.__globals__ is vars(retained)
    retained_binding=retained_prefix()
    entries,names,inventory=Counter(),set(),[]
    for spec in specs():
        for row in trace(spec):
            name=(row["flow"],row["name"]);assert name not in names;names.add(name)
            entries[row["exported"]]+=1
            inventory.append(dict(flow=row["flow"],step=row["index"],name=row["name"],exported=row["exported"],
                                  result=str(row["expected_result"]),after_sha256=list(map(host.sha,row["expected_after"]))))
    assert len(inventory)==EXPECTED_CALLS and dict(entries)==EXPECTED_ENTRIES
    return dict(flows=3,steps_per_flow=STEPS_PER_FLOW,cases=EXPECTED_CALLS,entries=dict(entries),
                retained_calls=RETAINED_CALLS,added_calls=ADDED_CALLS,retained_prefix=retained_binding,
                inventory=inventory,model_calls_are_native_calls=False,established_live_descriptors_by_model=0,
                native_calls=0,authored_parent_edges=[[a,b] for a,b in sorted(PARENTS.items())])
