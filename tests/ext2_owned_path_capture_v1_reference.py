#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-prefix capture and continuous ordinary ext2 state oracle."""
from __future__ import annotations
import hashlib,json,struct,sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_typed_openat_string_v1_lifecycle_reference as life
import ext2_typed_openat_v2_reference as parents
import author_ext2_owned_path_capture_v1 as author
host,cases,reference,owner,dispatch=life.host,life.cases,life.reference,life.owner,life.dispatch
INIT,DISPATCH=life.INIT,life.DISPATCH
OPENAT,CAPTURE=author.CALLER,author.CAPTURE
BASE,PAGE,TOTAL=author.CONTEXT_BYTES,author.CAPTURE_BYTES,author.WORKSPACE_BYTES
MASK=(1<<64)-1
BLOCK_SIZES=(1024,2048,4096)
FS_STEPS=77
REFERENCE_ONLY_STEPS=63
CAPTURE_CASES=48
EXPECTED_CALLS=279
EXPECTED_ENTRIES={CAPTURE:48,INIT:3,OPENAT:69,DISPATCH:159}
EXPORTS=(CAPTURE,INIT,OPENAT,DISPATCH)
PARAMETER_CODES={CAPTURE:[6,7],INIT:[6,7,7],OPENAT:[6,7,6],DISPATCH:[6,7,7]}
ROOT_NAMES=("image","workspace","source","output")
sha=lambda raw:hashlib.sha256(raw).hexdigest()
descriptors=lambda workspace:life.descriptors(workspace[:BASE])

def capture(source,destination):
 assert type(source) is type(destination) is bytes
 if len(destination)!=PAGE:return -22&MASK,destination,"destination-shape"
 first=source[:PAGE].find(b"\0")
 if first<0:
  return ((-36 if len(source)>=PAGE else -14)&MASK),destination,("name-limit" if len(source)>=PAGE else "readable-prefix")
 return first,source[:first+1]+destination[first+1:],"captured"

def capture_cases():
 rows=[]
 def add(name,source,layout="end",size=PAGE):
  destination=owner.poison(size,197)
  code,after,stage=capture(source,destination)
  rows.append(dict(name=name,source=source,destination=destination,layout=layout,
   expected_result=code,expected_after=after,stage=stage))
 for n in (0,1,63,64,65,254,255,256,4094,4095):
  raw=(b"a"*n)+b"\0"
  for layout in ("end","cross"):
   add("nul-"+str(n)+"-"+layout,raw,layout)
 for n in (0,1,2,63,64,65,255,256,4095,4096,4097,8192):
  add("missing-"+str(n),b"x"*n)
 add("nul-just-outside-limit",b"x"*4096+b"\0")
 add("early-nul-long-owned-suffix",b"\0"+b"Z"*8191)
 for size in (0,1,4095,4097):
  for kind,raw in (("fault",b""),("long",b"x"*4096),("nul",b"\0")):
   add("shape-"+str(size)+"-"+kind,raw,size=size)
 add("non-utf8-capture",b"\xff\xfe\0","cross")
 add("first-nul-only",b"/file\0ignored\0different", "cross")
 assert len(rows)==CAPTURE_CASES and len({r["name"] for r in rows})==len(rows)
 return tuple(rows)

def reference_only_plan():
 def opened(name,source,result,*,fd=reference.AT_FDCWD,flags=0,nr=257,layout="cross",workspace_bytes=TOTAL):
  return dict(name=name,exported=OPENAT,source=source,layout=layout,result=result,
   descriptor=fd,flags=flags,number=nr,workspace_bytes=workspace_bytes)
 def op(name,number,fd,result,*,argument=MASK,count=0,offset=0):
  return dict(name=name,exported=DISPATCH,number=number,descriptor=fd,result=result,
   argument=argument,count=count,offset=offset,source=b"",layout="end",workspace_bytes=BASE)
 rows=[
  dict(name="native-init",exported=INIT,result=0,source=b"",layout="end",workspace_bytes=BASE),
  opened("workspace-short-before-capture",b"",-22,workspace_bytes=TOTAL-1),
  opened("full-u64-number-before-capture",b"",-38,nr=(1<<32)|257),
  opened("flags-before-capture",b"",-95,flags=1),
  opened("short-source-fault",b"unterminated",-14),
  opened("full-source-name-limit",b"x"*4096,-36),
  opened("empty-captured-path",b"\0",-2,layout="end"),
  opened("longer-than-old64",b"/"+b"./"*33+b"file\0",0),
  op("read-long-path-file",0,0,7,count=7),
  op("close-long-path-file",3,0,0),
  opened("cross-page-nested-directory",b"/dir/nested\0",0,flags=reference.O_DIRECTORY|reference.O_CLOEXEC),
  op("alias-nested-directory",32,0,1),
  op("close-original-nested",3,0,0),
  opened("capture-real-parent-relative",b"../leaf\0",0,fd=1),
  op("read-parent-relative-file",0,0,7,count=7),
  op("alias-parent-relative-file",32,0,2),
  op("read-shared-file-cursor",0,2,5,count=5),
  op("pread-keeps-shared-cursor",17,0,4,count=4,offset=1),
  op("close-original-file",3,0,0),
  opened("reopen-relative-fd-reuse",b"../leaf\0",0,fd=1,flags=reference.O_CLOEXEC),
  op("read-reopened-cursor",0,0,4,count=4),
  op("dup2-replaces-independent",33,2,0,argument=0),
  op("read-replaced-cursor",0,0,3,count=3),
  op("close-file-alias",3,2,0),
  op("close-last-file",3,0,0),
  opened("source-fault-with-live-directory",b"../leaf",-14,fd=1),
  opened("capture-dotdot-directory",b"..\0",0,fd=1,flags=reference.O_DIRECTORY),
  op("close-nested-alias",3,1,0),
  opened("relative-from-parent-directory",b"../file\0",1,fd=0),
  op("read-parent-root-file",0,1,6,count=6),
  op("close-parent-root-file",3,1,0),
  op("close-parent-directory",3,0,0),
  opened("maximum4095-valid-name",b"/"*4091+b"file\0",0),
  op("read-maximum-path-file",0,0,1,count=1),
  op("close-maximum-path-file",3,0,0),
  opened("captured-overlong-component",b"/"+b"x"*256+b"\0",-36),
  opened("captured-non-utf8-name",b"/"+cases.BYTE_NAME+b"\0",0),
  op("read-non-utf8-name",0,0,8,count=8),
  op("close-non-utf8-name",3,0,0),
  opened("captured-bad-relative-dirfd",b"file\0",-9,fd=7),
  opened("nul-ignores-source-suffix",b"/file\0malicious-unselected-path",0),
  op("close-suffix-file",3,0,0),
 ]
 rows.extend(opened("fill-fd-"+str(fd),b"/file\0",fd,layout="end") for fd in range(8))
 rows.extend((
  opened("fd-full-before-source-fault",b"",-24),
  opened("fd-full-before-empty",b"\0",-24),
  opened("fd-full-before-name-limit",b"x"*4096,-24),
  opened("flags-before-fd-full",b"",-95,flags=1),
 ))
 rows.extend(op("close-filled-fd-"+str(fd),3,fd,0) for fd in range(8))
 rows.append(op("final-closed-read",0,0,-9,count=1))
 assert len(rows)==REFERENCE_ONLY_STEPS and len({r["name"] for r in rows})==REFERENCE_ONLY_STEPS
 return tuple(rows)

def plan():
 """Retain every original 77-step lifecycle; replace only pathname transport."""
 rows=[]
 for index,old in enumerate(life.plan(),1):
  row=dict(old,retained_index=index,retained_exported=old["exported"],
   exported=OPENAT if old["exported"]==life.OPENAT else old["exported"],
   source=b"",layout="end",workspace_bytes=BASE)
  if old["exported"]==life.OPENAT:
   source=old.get("captured_path",reference.captured(old["prefix"]))
   assert type(source) is bytes and len(source)==PAGE
   row.update(source=source,layout="cross",workspace_bytes=TOTAL,number=257)
  rows.append(row)
 assert len(rows)==FS_STEPS==life.STEPS_PER_FLOW
 assert Counter(r["exported"] for r in rows)=={INIT:1,OPENAT:23,DISPATCH:53}
 return tuple(rows)

def initial(spec):
 image,context,_path,output=life.initial_buffers(spec)
 return image,context+owner.poison(PAGE,229),b"",output

def patches(step):
 if step["exported"]==INIT:return ()
 if step["exported"]==OPENAT:
  return ((1,0,struct.pack("<Q",step["number"])),
   (1,24,struct.pack("<4Q",step["descriptor"]&MASK,MASK,step["flags"]&MASK,MASK)))
 words=(step["descriptor"],step["argument"],step["count"])
 if step["number"] in (0,17):words+=(step["offset"],)
 return ((1,0,struct.pack("<Q",step["number"])),(1,24,struct.pack("<"+"Q"*len(words),*words)))

def apply(before,step):
 after=list(before)
 for index,at,raw in patches(step):
  value=bytearray(after[index]);value[at:at+len(raw)]=raw;after[index]=bytes(value)
 after[2]=step["source"]
 assert after[0]==before[0] and after[3]==before[3]
 assert after[1][8:24]==before[1][8:24] and after[1][56:]==before[1][56:]
 return tuple(after)

def preflight(context):
 try:
  reference.require(len(context)==BASE,22,"shape")
  reference.require(reference.regular.bound(context),5,"bound")
  reference.require(owner.get(context)==257,38,"syscall-number")
  reference.require((owner.get(context,40)&0xffffffff) in reference.FLAGS,95,"flags-profile")
  reference.allocation(context)
  return 0,"preflight-admitted"
 except reference.AdmissionError as error:return -error.errno&MASK,error.stage

def composed(image,workspace,source,*,declared=TOTAL):
 assert len(workspace)==TOTAL
 if declared!=TOTAL:return -22&MASK,workspace,dict(stage="workspace-shape",capture_performed=False)
 context,scratch=workspace[:BASE],workspace[BASE:]
 code,stage=preflight(context)
 if code:return code,workspace,dict(stage=stage,capture_performed=False)
 length,after,stage=capture(source,scratch)
 if length>=1<<63:return length,workspace,dict(stage=stage,capture_performed=False)
 expected=parents.explain(image,context,after)
 return expected["code"],expected["context"]+after,dict(stage=expected.get("stage","resolved"),
   capture_performed=True,captured_length=length,captured_bytes=length+1,
   parser_trace=expected.get("trace",[]))

def expected_fs(spec,step,inputs):
 image,workspace,source,output=inputs
 context=workspace[:BASE]
 if step["exported"]==OPENAT:
  code,after,detail=composed(image,workspace,source,declared=step["workspace_bytes"])
  result=(image,after,source,output)
  if code<8:
   prefix=source[:source.index(b"\0")]
   fd=step["descriptor"]&0xffffffff
   start=2 if prefix.startswith(b"/") or fd==reference.AT_FDCWD else descriptors(workspace)[fd]["inode"]
   fixture=cases.fixture(spec["block_size"])
   inode,kind=parents.logical_target(fixture["nodes"],life.PARENTS,prefix,start)
   actual=descriptors(after)[code]
   assert (actual["inode"],actual["kind"])==(inode,2 if kind==0x4000 else 3)
   detail.update(logical_start=start,logical_inode=inode,logical_kind=kind,
     authored_parent_edges=[[2,2],[3,2],[4,3]])
 else:
  code,changed,after_output=dispatch.oracle(step["exported"],image,context,output)
  result=(image,changed+workspace[BASE:],source,after_output)
  detail=dict(stage="native-init" if step["exported"]==INIT else "original-dispatch")
  if step.get("number") in (0,17) and code<1<<63:
   desc=descriptors(workspace)[step["descriptor"]]
   fixture=cases.fixture(spec["block_size"])
   at=desc["cursor"] if step["number"]==0 else step["offset"]
   expected=fixture["nodes"][desc["inode"]]["data"][at:at+step["count"]]
   assert code==len(expected) and after_output==expected+output[len(expected):]
   detail.update(logical_inode=desc["inode"],logical_offset=at,read_hex=expected.hex())
 assert code==(step["result"]&MASK),(step["name"],code,step["result"],detail)
 assert result[0]==image and result[2]==source and result[1][:128]==workspace[:128]
 assert dispatch.bound(result[1][:BASE])
 if step["exported"]==OPENAT:
  if not detail["capture_performed"]:assert result==inputs
  else:
   n=detail["captured_bytes"]
   assert result[1][BASE:BASE+n]==source[:n]
   assert result[1][BASE+n:]==workspace[BASE+n:]
  if code<8:
   old,new=descriptors(workspace),descriptors(result[1])
   assert not old[code]["live"] and new[code]["live"]
   assert new[code]["fd_generation"]>old[code]["fd_generation"] and new[code]["cursor"]==0
 elif step.get("number")==17 and code<1<<63:assert result[1]==workspace
 if step["name"]=="final-closed-read":assert not any(r["live"] for r in descriptors(result[1]))
 return code,result,detail

def specs():
 return tuple(dict(name="owned-path-"+str(n),block_size=n) for n in BLOCK_SIZES)

def reference_only_trace(spec):
 """Extra priority/error examples for pure checks; never counted as native."""
 state=initial(spec)
 for index,step in enumerate(reference_only_plan(),1):
  before=state;inputs=apply(before,step)
  code,after,detail=expected_fs(spec,step,inputs)
  yield dict(kind="reference-only",flow=spec["name"],index=index,**step,
   before=before,inputs=inputs,expected_result=code,expected_after=after,
   fact=detail,descriptors_after=descriptors(after[1]))
  state=after

def filesystem_roots(roots):
 return roots[0],roots[1][:BASE],roots[3]

def retained_staging(step,old,inputs,after,detail):
 assert (step["name"],step["retained_index"],step["retained_exported"])==(
  old["name"],old["index"],old["exported"])
 assert filesystem_roots(inputs)==filesystem_roots(old["inputs"])
 assert filesystem_roots(after)==filesystem_roots(old["expected_after"])
 assert detail["retained_result"]==old["expected_result"]
 assert descriptors(after[1])==old["descriptors_after"]
 # Caller still writes exactly the original request bytes. Its former path
 # input is now a distinct readonly source; capture scratch is never caller-set.
 old_patches=tuple(item for item in old["patches"] if item[0]!=2)
 assert patches(step)==old_patches
 if step["exported"]==OPENAT:
  assert inputs[2]==old["inputs"][2]
  assert old["patches"][-1]==(2,0,inputs[2])
  if detail["capture_performed"]:
   count=detail["captured_bytes"]
   assert after[1][BASE:BASE+count]==old["inputs"][2][:count]
   delta="Real capture writes first NUL-inclusive prefix; private suffix persists."
  else:
   assert after[1][BASE:]==inputs[1][BASE:]
   delta="Capture refusal leaves its entire private destination unchanged."
 else:
  assert inputs[2]==b"" and inputs[1][BASE:]==after[1][BASE:]
  delta="No pathname view passed; private capture suffix remains owned and unchanged."
 return dict(original_flow=old["flow"],original_step=old["index"],
  original_name=old["name"],original_export=old["exported"],
  result_exact=True,complete_image_context_output_exact=True,all_fd_ofd_rows_exact=True,
  original_request_patches_exact=True,
  original_fs_after_sha256=list(map(sha,filesystem_roots(old["expected_after"]))),
  pathname_source_exact=step["exported"]==OPENAT,
  caller_does_not_prepopulate_private_capture=True,capture_staging_difference=delta)

def trace(spec):
 state=initial(spec)
 old_spec=next(item for item in life.specs() if item["block_size"]==spec["block_size"])
 for index,(step,old) in enumerate(zip(plan(),life.trace(old_spec),strict=True),1):
  before=state;inputs=apply(before,step)
  code,after,detail=expected_fs(spec,step,inputs)
  assert filesystem_roots(before)==filesystem_roots(old["before"])
  assert code==old["expected_result"]
  detail["retained_result"]=code
  detail["retained_lifecycle"]=retained_staging(step,old,inputs,after,detail)
  yield dict(kind="filesystem",flow=spec["name"],index=index,**step,
   before=before,inputs=inputs,expected_result=code,expected_after=after,
   fact=detail,descriptors_after=descriptors(after[1]))
  state=after

def summary():
 capture_rows=capture_cases();steps=plan();counts=Counter({CAPTURE:len(capture_rows)})
 records=[]
 for spec in specs():
  for row in trace(spec):
   counts[row["exported"]]+=1
   records.append(dict(flow=row["flow"],index=row["index"],name=row["name"],exported=row["exported"],
    result=str(row["expected_result"]),after_sha256=list(map(sha,row["expected_after"])),
    capture_performed=row["fact"].get("capture_performed",False)))
 assert sum(counts.values())==EXPECTED_CALLS and dict(counts)==EXPECTED_ENTRIES
 assert len(records)==life.EXPECTED_CALLS==231
 return dict(capture_cases=CAPTURE_CASES,filesystem_flows=3,filesystem_steps=FS_STEPS,
  filesystem_calls=3*FS_STEPS,expected_calls=EXPECTED_CALLS,entries=dict(counts),
  capture_inventory=[dict(name=r["name"],source_sha256=sha(r["source"]),source_bytes=len(r["source"]),
   destination_bytes=len(r["destination"]),layout=r["layout"],result=str(r["expected_result"]),
   after_sha256=sha(r["expected_after"]),stage=r["stage"]) for r in capture_rows],
  filesystem_inventory=records,
  retained_lifecycle=dict(original_calls=231,original_steps_per_flow=77,
   original_105_prefix_preserved=True,all_231_results_exact=True,
   complete_image_context_output_exact=True,all_fd_ofd_rows_exact=True,
   all_original_cases_and_order_preserved=True,
   capture_layer_differences=["Original 4096-byte path input is a fresh readonly owned source.",
    "No caller store initializes the private capture destination for an open call.",
    "Capture writes through first NUL only; destination suffix persists.",
    "On original no-NUL refusal the private capture destination remains unchanged.",
    "Non-open calls retain the original context extent and do not pass a path root."],
   previous_63_step_candidate_not_executed=True),
  model_native_calls=0,model_guest_executions=0,
  actual_allocations_established_by_model=0,current_mm_access_qualified=False)
