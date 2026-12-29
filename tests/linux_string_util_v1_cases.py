#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-slice models for four bounded Linux string utilities.

Models use immutable first-NUL prefixes, byte stripping, equality/concatenation
and original-position replacement. No HIA parser, compiler or native library is
imported. Original-entry fields are model predictions, not observed C calls.
"""
from __future__ import annotations
import hashlib,itertools,json
from functools import lru_cache
from pathlib import Path
MASK64=(1<<64)-1
BAD_SHAPE=(-256)&MASK64
SKIP="native_linux_skip_spaces_v1"
TRIM="native_linux_strim_v1"
STREQ="native_linux_sysfs_streq_v1"
REPLACE="native_linux_strreplace_v1"
EXPORTS=(SKIP,TRIM,STREQ,REPLACE)
ROOT=Path(__file__).resolve().parents[1]
VECTORS=ROOT/"tests/fixtures/linux_string_util_v1/ctype-parent.json"
VECTORS_SHA="7fae7ae0e9b362cc38f59f21dbd35d8ee8c695b4068aee316222ceb523bb9405"
def require(condition,message):
 if not condition:raise ValueError(message)
def u64(value):
 require(type(value) is int and 0<=value<=MASK64,"Exact complete u64 required")
 return value
def poison(size,seed=0):
 require(type(size) is int and 0<=size<=8192,"Bounded poison size")
 return bytes((index*73+seed*29+0xa5)&255 for index in range(size))
@lru_cache(maxsize=1)
def spaces():
 raw=VECTORS.read_bytes()
 require(hashlib.sha256(raw).hexdigest()==VECTORS_SHA,"Pinned ctype extraction changed")
 ctype=json.loads(raw)["ctype"]
 require(len(ctype["full_256_flags"])==256 and ctype["space_mask"]==32,"Incomplete original ctype data")
 answer=bytes(i for i,flags in enumerate(ctype["full_256_flags"]) if flags&ctype["space_mask"])
 require(answer==bytes((9,10,11,12,13,32,160)),"Fixed Linux whitespace classification differs")
 return answer
def model(export,first,second=b"",first_length=None,second_length=None,first_offset=0,second_offset=0,raw_old=0,raw_new=0):
 require(export in EXPORTS and type(first) is bytes and type(second) is bytes,"Known export and complete binary roots required")
 for off,data in ((first_offset,first),(second_offset,second)):
  require(type(off) is int and 0<=off<=len(data),"View base outside enclosing root")
 if first_length is None:first_length=len(first)-first_offset
 if second_length is None:second_length=len(second)-second_offset
 for value in (first_length,second_length,raw_old,raw_new):u64(value)
 if export!=STREQ:require(second==b"" and second_length==second_offset==0,"One-view export has no second allocation")
 if export!=REPLACE:require(raw_old==raw_new==0,"Unused selector arguments must be zero")
 result=dict(return_code=BAD_SHAPE,first_after_hex=first.hex(),second_after_hex=second.hex(),original_entries=0,ordered_stores=[])
 shape=1<=first_length<=4096 and (export!=STREQ or 1<=second_length<=4096)
 if not shape:return result
 require(first_offset+first_length<=len(first),"Admitted first view must be fully resident")
 if export==STREQ:require(second_offset+second_length<=len(second),"Admitted second view must be fully resident")
 first_span=first[first_offset:first_offset+first_length];nul=first_span.find(b"\0")
 if nul<0:return result
 left=first_span[:nul]
 if export==STREQ:
  right_span=second[second_offset:second_offset+second_length];right_nul=right_span.find(b"\0")
  if right_nul<0:return result
  right=right_span[:right_nul]
  result.update(return_code=int(left==right or left==right+b"\n" or right==left+b"\n"),original_entries=1)
  return result
 answer=0;root=bytearray(first);writes=[]
 def write(index,value):
  absolute=first_offset+index
  require(0<=index<=nul,"Write escapes original first NUL")
  writes.append(dict(root="first",offset=index,allocation_offset=absolute,before=root[absolute],after=value))
  root[absolute]=value
 if export==SKIP:answer=len(left)-len(left.lstrip(spaces()))
 elif export==TRIM:
  if left:
   end=len(left.rstrip(spaces()));write(end,0)
   kept=left[:end];answer=len(kept)-len(kept.lstrip(spaces()))
 elif export==REPLACE:
  old=raw_old&255;new=raw_new&255
  positions=[at for at,value in enumerate(left) if value==old]
  for position in positions:write(position,new)
 else:raise ValueError("Unknown model entry")
 result.update(return_code=answer,first_after_hex=bytes(root).hex(),original_entries=1,ordered_stores=writes)
 return result
def make_case(label,family,export,first,second=b"",*,first_length=None,second_length=None,first_offset=0,second_offset=0,raw_old=0,raw_new=0):
 require(type(first) is bytes and type(second) is bytes,"Case roots must be bytes")
 return dict(id=label,family=family,export=export,first_hex=first.hex(),second_hex=second.hex(),
  first_length=len(first)-first_offset if first_length is None else first_length,
  second_length=len(second)-second_offset if second_length is None else second_length,
  first_offset=first_offset,second_offset=second_offset,raw_old=raw_old,raw_new=raw_new)
def expected(case):
 return model(case["export"],bytes.fromhex(case["first_hex"]),bytes.fromhex(case["second_hex"]),
  case["first_length"],case["second_length"],case["first_offset"],case["second_offset"],case["raw_old"],case["raw_new"])
def literal_checks():
 rows=[]
 def check(export,first,wanted,after,stores,second=b"",**kwargs):
  case=make_case("literal-%03d"%len(rows),"explicit-literal",export,first,second,**kwargs)
  got=expected(case)
  require((got["return_code"],got["first_after_hex"],got["second_after_hex"],len(got["ordered_stores"]))==
          (wanted,after.hex(),second.hex(),stores),"Explicit independent literal differs")
  rows.append(dict(case=case,return_code=wanted,first_after_hex=after.hex(),store_count=stores))
 for raw,answer in ((b"\0tail",0),(b" \t\xa0A \0",3),(b"\xa0\xa0\0Z",2),(b"\x85 \0",0)):
  check(SKIP,raw,answer,raw,0)
 for raw,answer,after,count in (
  (b"\0tail",0,b"\0tail",0),(b"A\0tail",0,b"A\0tail",1),
  (b" \tA \t\0TAIL",2,b" \tA\0\t\0TAIL",1),
  (b" \t\xa0\0X",0,b"\0\t\xa0\0X",1),
  (b"\xa0A\xa0\0",1,b"\xa0A\0\0",1),(b"\x85\0",0,b"\x85\0",1)):
  check(TRIM,raw,answer,after,count)
 for left,right,wanted in ((b"x",b"x",1),(b"x",b"x\n",1),(b"x\n",b"x\n\n",1),
  (b"x",b"x\n\n",0),(b"",b"\n",1),(b"",b"\n\n",0),(b"\n",b"\n\n",1),
  (b"x\r",b"x",0),(b"x",b"x\r",0),(b"x\n",b"x\r",0),(b"A",b"AB",0)):
  check(STREQ,left+b"\0TAIL",wanted,left+b"\0TAIL",0,right+b"\0TAIL")
 for first,old,new,after,count in (
  (b"aba\0a",97,0,b"\0b\0\0a",2),(b"aba\0a",97,97,b"aba\0a",2),
  (b"aba\0a",0,122,b"aba\0a",0),(b"\0abc",97,122,b"\0abc",0),
  (b"\xffx\xff\0T",MASK64,256,b"\0x\0\0T",2),
  (b"aba\0",97+(1<<32),122+(1<<48),b"zbz\0",2)):
  check(REPLACE,first,0,after,count,raw_old=old,raw_new=new)
 return rows
def cases():
 rows=[]
 def add(family,export,first,second=b"",**kwargs):
  rows.append(make_case("case-%05d"%len(rows),family,export,first,second,**kwargs))
 for record in literal_checks():
  row=dict(record["case"]);row["id"]="case-%05d"%len(rows);rows.append(row)
 for length in range(4):
  for values in itertools.product((65,44,32,9,160),repeat=length):
   span=bytes(values)+b"\0TAIL"
   for export in (SKIP,TRIM):add("short-whitespace-grammar",export,span)
 for value in range(256):
  byte=bytes((value,))
  add("all-byte-leading-space",SKIP,byte+b"A\0T")
  add("all-byte-middle-space",SKIP,b" "+byte+b"A\0T")
  add("all-byte-trim-end",TRIM,b" "+b"A"+byte+b"\0T")
  add("all-byte-trim-both",TRIM,byte+b"A"+byte+b"\0T")
  for new in (0,value,255):
   add("all-old-bytes",REPLACE,byte+b"Q"+byte+b"\0"+byte,raw_old=value,raw_new=new)
  add("all-new-bytes",REPLACE,b"aba\0a",raw_old=97,raw_new=value)
  add("all-byte-streq-newline",STREQ,b"A"+byte+b"\0T",b"A"+byte+b"\n\0T")
  add("all-byte-streq-mismatch",STREQ,byte+b"\n\0T",byte+b"\r\0T")
 short=[b""]+[bytes(x) for size in (1,2) for x in itertools.product((97,10,13,160),repeat=size)]
 for left in short:
  for right in short:add("short-sysfs-grammar",STREQ,left+b"\0L",right+b"\0R")
 for left_count in range(5):
  for right_count in range(5):
   for prefix in (b"",b"A"):add("multiple-newline-relation",STREQ,prefix+b"\n"*left_count+b"\0",prefix+b"\n"*right_count+b"\0")
 for old in (97,353,97+(1<<32),97+(1<<48),MASK64,1<<63):
  for new in (0,256,122,378,122+(1<<32),MASK64,1<<63):
   add("full-u64-selector-projection",REPLACE,b"a\xffa\x80a\0T",raw_old=old,raw_new=new)
 for length in (1,2,3,7,8,15,16,31,32,63,64,255,256,511,512,1023,1024,2047,2048,4095,4096):
  content=b"A"*(length-1)+b"\0";whitespace=b"\xa0"*(length-1)+b"\0"
  for export in (SKIP,TRIM):
   add("resident-length-boundary",export,content);add("all-space-length-boundary",export,whitespace)
  add("all-replacement-length-boundary",REPLACE,content,raw_old=65,raw_new=0)
  add("same-byte-replacement-length-boundary",REPLACE,content,raw_old=65,raw_new=65)
  add("equal-sysfs-length-boundary",STREQ,content,content)
  for export in (SKIP,TRIM,REPLACE):
   add("NUL-outside-view",export,b"A"*length+b"\0T",first_length=length)
  add("first-missing-NUL",STREQ,b"A"*length,b"A\0")
  add("second-missing-NUL",STREQ,b"A\0",b"A"*length)
 for raw_length in (0,4097,1<<32,1<<63,MASK64):
  for export in EXPORTS:
   add("full-u64-first-shape",export,b"A\0",b"A\0" if export==STREQ else b"",first_length=raw_length)
  add("second-shape-precedes-first-access",STREQ,b"AA",b"A\0",second_length=raw_length)
  add("dual-shape-refusal",STREQ,b"",b"",first_length=raw_length,second_length=raw_length)
 for length in (1,2,7,255,4096):
  for export in (SKIP,TRIM,REPLACE):add("resident-missing-NUL",export,b"A"*length)
  add("first-missing-second-unscanned",STREQ,b"A"*length,b"B\0TAIL")
 for offset in range(8):
  root=poison(offset)+b" \xa0A \t\0"+poison(9,offset)
  for export in (SKIP,TRIM,REPLACE):
   add("alignment-and-root-canaries",export,root,first_offset=offset,first_length=6,
       raw_old=32 if export==REPLACE else 0,raw_new=97 if export==REPLACE else 0)
  for second_offset in range(8):
   left=poison(offset)+b"A\0"+poison(7,offset);right=poison(second_offset,3)+b"A\n\0"+poison(5,second_offset)
   add("dual-independent-alignment",STREQ,left,right,first_offset=offset,second_offset=second_offset,first_length=2,second_length=3)
 require(len({r["id"] for r in rows})==len(rows),"Duplicate case identifiers")
 return rows
def controls():
 definitions=[
  ("trim-store-at-old-nul",TRIM,b" A \0",b"",{},1,b" A \0"),
  ("replace-uses-new-selector",REPLACE,b"aba\0",b"",dict(raw_old=97,raw_new=122),0,b"aba\0"),
  ("sysfs-accepts-non-newline",STREQ,b"A\0",b"AB\0",{},1,b"A\0")]
 rows=[]
 for variant,export,first,second,kwargs,status,after in definitions:
  row=make_case("wrong-"+variant,"incorrect-source-witness",export,first,second,**kwargs)
  row.update(variant=variant,wrong_return_code=status,wrong_first_after_hex=after.hex(),wrong_second_after_hex=second.hex())
  good=expected(row)
  require((status,after.hex(),second.hex())!=(good["return_code"],good["first_after_hex"],good["second_after_hex"]),"Wrong witness is not distinct")
  rows.append(row)
 return rows
def reuse_sequences():
 def step(export,*,update=None,expected_return=0,**kwargs):
  return dict(export=export,update={} if update is None else {k:v.hex() for k,v in update.items()},expected_return=expected_return,**kwargs)
 def group(name,first,second,steps):
  return dict(name=name,initial_first_hex=first.hex(),initial_second_hex=second.hex(),steps=steps)
 return [
  group("trim-idempotent-and-skip",b" \tA \t\0TAIL",b"",[
   step(TRIM,expected_return=2),step(TRIM,expected_return=2),step(SKIP,expected_return=2)]),
  group("replace-inserted-NUL-and-caller-restore",b"aba\0Z",b"",[
   step(REPLACE,raw_old=97,raw_new=0),step(REPLACE,raw_old=98,raw_new=99),
   step(REPLACE,raw_old=97,raw_new=97,update={"first":b"aba\0Z"}),
   step(REPLACE,raw_old=97,raw_new=122)]),
  group("dual-sysfs-caller-updates",b"A\0XX",b"A\n\0X",[
   step(STREQ,expected_return=1),step(STREQ,update={"second":b"A\r\0X"},expected_return=0),
   step(STREQ,update={"first":b"B\0XX","second":b"B\0XX"},expected_return=1)]),
  group("refusal-then-trim-same-root",b"abcd",b"",[
   step(TRIM,expected_return=BAD_SHAPE),step(TRIM,update={"first":b"  \0Z"}),
   step(REPLACE,raw_old=32,raw_new=97),step(SKIP)]),
  group("offset-view-reuse",b"P\xa0A\0T",b"",[
   step(SKIP,first_offset=1,first_length=4,expected_return=1),
   step(TRIM,first_offset=1,first_length=4,expected_return=1),
   step(REPLACE,first_offset=1,first_length=4,raw_old=160,raw_new=0),
   step(SKIP,first_offset=1,first_length=4)]),
  group("sysfs-nontransitivity",b"x\0PPP",b"x\n\0PP",[
   step(STREQ,expected_return=1),
   step(STREQ,update={"first":b"x\n\0PP","second":b"x\n\n\0P"},expected_return=1),
   step(STREQ,update={"first":b"x\0PPP"},expected_return=0)])
 ]
def reuse_case(spec,step,first,second,index):
 kwargs={key:value for key,value in step.items() if key not in ("export","update","expected_return")}
 return make_case(spec["name"]+"-%d"%index,"same-allocation-reuse",step["export"],first,second,**kwargs)
def reuse_model_checks():
 groups=[]
 for spec in reuse_sequences():
  roots={"first":bytes.fromhex(spec["initial_first_hex"]),"second":bytes.fromhex(spec["initial_second_hex"])};calls=[]
  for index,step in enumerate(spec["steps"]):
   for name,value in step["update"].items():
    raw=bytes.fromhex(value);require(len(raw)==len(roots[name]),"Caller update changes retained size");roots[name]=raw
   case=reuse_case(spec,step,roots["first"],roots["second"],index);got=expected(case)
   require(got["return_code"]==step["expected_return"],"Explicit reuse return literal differs");calls.append(dict(case=case,model=got))
   roots={"first":bytes.fromhex(got["first_after_hex"]),"second":bytes.fromhex(got["second_after_hex"])}
  groups.append(dict(name=spec["name"],calls=calls))
 require(sum(len(x["calls"]) for x in groups)==21,"Reuse call inventory differs")
 require(sum(bool(step["update"]) for spec in reuse_sequences() for step in spec["steps"])==6,"Caller update inventory differs")
 return groups
def preflight():
 literal_checks();controls();reuse_model_checks();rows=cases()
 for row in rows:expected(row)
 return dict(status="PASS_INDEPENDENT_MODEL",ordinary_cases=len(rows),wrong_witnesses=3,reuse_calls=21,
  caller_updates=6,ctype_bytes_checked=256,source_interpretations=0,native_calls=0,original_C_calls=0,compiler_calls=0)
