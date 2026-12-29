#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bytes.find/set model and compact boundary fixtures; no native execution."""
from __future__ import annotations
SEARCH="native_linux_strnchrnul_v1"
SEPARATE="native_linux_strsep_v1"
MASK=(1<<64)-1
MAX_VIEW=(1<<63)-1
BAD=(-256)&MASK
def exact_u64(value):
 if type(value) is not int or not 0<=value<=MASK:raise ValueError("Full u64 required")
 return value
def model(export,roots,scalars,declared_lengths=None):
 """Use whole-slice searches and set membership, not the HIA byte-scan CFG."""
 data={name:bytes.fromhex(raw) for name,raw in roots.items()}
 lengths={name:len(raw) for name,raw in data.items()}
 if declared_lengths is not None:
  if set(declared_lengths)!=set(lengths):raise ValueError("Wrong declared-length set")
  lengths={name:exact_u64(value) for name,value in declared_lengths.items()}
 result={"return_code":BAD,"roots_after":dict(roots)}
 if export==SEARCH:
  if set(data)!={"root"} or set(scalars)!={"value","count"}:raise ValueError("Wrong search roots/scalars")
  value=exact_u64(scalars["value"])&255;count=exact_u64(scalars["count"])
  if lengths["root"]>MAX_VIEW:return result
  if lengths["root"]!=len(data["root"]):raise ValueError("Accepted modeled root must be fully resident")
  window=data["root"][:min(count,len(data["root"]))]
  offsets=[offset for offset in (window.find(b"\0"),window.find(bytes([value]))) if offset>=0]
  if offsets:result["return_code"]=min(offsets)
  elif count<=len(data["root"]):result["return_code"]=count
  return result
 if export!=SEPARATE or set(data)!={"source","delimiters","cursor"} or scalars:
  raise ValueError("Wrong separator roots/scalars")
 if lengths["source"]>MAX_VIEW or lengths["delimiters"]>MAX_VIEW or lengths["cursor"]!=8:return result
 if any(lengths[name]!=len(raw) for name,raw in data.items()):
  raise ValueError("Accepted modeled roots must be fully resident")
 begin=int.from_bytes(data["cursor"],"little")
 if begin==MASK:result["return_code"]=MASK;return result
 if begin>=len(data["source"]):return result
 source_nul=data["source"].find(b"\0",begin)
 source_end=source_nul if source_nul>=0 else len(data["source"])
 delim_nul=data["delimiters"].find(b"\0")
 delimiters=set(data["delimiters"][:delim_nul if delim_nul>=0 else len(data["delimiters"])])
 for index,byte in enumerate(data["source"][begin:source_end],begin):
  if byte in delimiters:
   changed=bytearray(data["source"]);changed[index]=0
   result["roots_after"]["source"]=bytes(changed).hex()
   result["roots_after"]["cursor"]=(index+1).to_bytes(8,"little").hex()
   result["return_code"]=begin
   return result
  if delim_nul<0:return result
 if source_nul>=0:
  result["return_code"]=begin
  result["roots_after"]["cursor"]=MASK.to_bytes(8,"little").hex()
 return result
def search(label,source,value,count):
 return dict(id="search-"+label,family=label,export=SEARCH,roots={"root":source.hex()},
             scalars={"value":value,"count":count})
def separate(label,source,delimiters,cursor):
 if isinstance(cursor,int):cursor=exact_u64(cursor).to_bytes(8,"little")
 return dict(id="separator-"+label,family=label,export=SEPARATE,
             roots={"source":source.hex(),"delimiters":delimiters.hex(),"cursor":cursor.hex()},scalars={})
def expected(case):
 return model(case["export"],case["roots"],case["scalars"],case.get("declared_lengths"))
def cases():
 rows=[
 search("empty-zero",b"",0,0),search("empty-wide-selector-zero",b"",MASK,0),
 search("empty-required-read",b"",97,1),search("single-match",b"a",97,1),
 search("single-count-stop",b"a",98,1),search("single-missing-next",b"a",98,2),
 search("match-before-huge-count",b"a",97,MASK),search("nul-first",b"\0tail",0,MASK),
 search("nul-with-unmatched-selector",b"\0tail",255,10),
 search("count-before-nul",b"ab\0tail",122,1),search("count-at-nul",b"ab\0tail",122,2),
 search("reads-nul",b"ab\0tail",122,3),search("huge-count-nul",b"ab\0tail",122,MASK),
 search("first-byte",b"ab\0tail",97,9),search("second-byte",b"ab\0tail",98,9),
 search("zero-count-nonempty",b"ab\0tail",97,0),search("zero-selector",b"ab\0tail",0,9),
 search("after-nul-ignored",b"a\0b",98,3),search("last-resident-match",b"ab",98,2),
 search("unterminated-count-exhausted",b"abc",122,3),search("unterminated-read-refused",b"abc",122,4),
 search("selector-high32",b"a\0",(1<<32)+97,9),
 search("selector-high63",b"a\0",(1<<63)+97,9),
 search("selector-high-bits-zero",b"a\0",1<<63,9),
 search("all-one-selector",b"\xff\0",MASK,9),
 search("high-byte-selector",b"\x80\xff\0",128,9),
 search("count-high32",b"ab\0",122,(1<<32)+1),
 search("count-high63-no-nul",b"ab",122,(1<<63)+1),
 separate("null-empty",b"",b"",MASK),
 separate("null-nonnul-unused",b"garbage",b"unused",MASK),
 separate("empty-root-offset-zero",b"",b",\0",0),
 separate("empty-token-empty-delimiter-root",b"\0",b"",0),
 separate("empty-token-suffix",b"\0tail",b",\0",0),
 separate("empty-delimiter",b"abc\0suffix",b"\0",0),
 separate("missing-delimiter-first-byte",b"a\0",b"",0),
 separate("early-delimiter-no-terminators",b"a",b"a",0),
 separate("last-resident-delimiter",b"ab",b"b\0",0),
 separate("no-delimiter-no-source-nul",b"ab",b",\0",0),
 separate("missing-delimiter-nul-before-later-match",b"a;b\0",b",;",0),
 separate("early-match-with-missing-delimiter-nul",b";b\0",b",;",0),
 separate("delimiter-suffix-ignored",b"abc\0",b"\0a",0),
 separate("source-prefix-ignored",b"x\0a,b\0tail",b",\0",2),
 separate("cursor-on-nul",b"a\0tail",b"",1),
 separate("cursor-one-past",b"a\0",b",\0",2),
 separate("cursor-high32",b"a\0",b",\0",(1<<32)+1),
 separate("cursor-high63",b"a\0",b",\0",(1<<63)+1),
 separate("cursor-almost-null",b"a\0",b",\0",MASK-1),
 separate("leading-separator",b",a\0",b",\0",0),
 separate("consecutive-separator",b"a,,b\0",b",\0",2),
 separate("trailing-separator",b"a,\0suffix",b",\0",0),
 separate("duplicate-delimiters",b"ab;c\0",b";;,\0",0),
 separate("multi-delimiter",b"a:b,c\0",b",:;\0ignored",0),
 separate("high-byte-delimiter",b"\x80\xffz\0suffix",b"\xff\0",0),
 separate("empty-cursor-view",b"a\0",b",\0",b""),
 separate("short-cursor-view",b"a\0",b",\0",b"\xa5"*7),
 separate("long-cursor-view",b"a\0",b",\0",b"\xa5"*9),
 ]
 if len({row["id"] for row in rows})!=len(rows):raise ValueError("Duplicate case ID")
 return rows
def logical_shape_cases():
 rows=[]
 for value in ((1<<63),(1<<63)+8,MASK):
  row=search("logical-shape-"+str(value),b"",97,0)
  row["declared_lengths"]={"root":value};rows.append(row)
  for name in ("source","delimiters","cursor"):
   row=separate("logical-shape-"+name+"-"+str(value),b"",b"",MASK)
   row["declared_lengths"]={key:len(bytes.fromhex(raw)) for key,raw in row["roots"].items()}
   row["declared_lengths"][name]=value;rows.append(row)
 return rows
def controls():
 rows=[
  search("wrong-inclusive-count",b"ab\0",122,1),
  separate("wrong-no-advance",b"a,b\0",b",\0",0),
  separate("wrong-dropped-empty-final-token",b"\0",b",\0",0),
 ]
 rows[0].update(variant="search-count-inclusive",wrong_return_code=2,wrong_roots_after=dict(rows[0]["roots"]))
 changed=dict(rows[1]["roots"]);changed["source"]=b"a\0b\0".hex();changed["cursor"]=(1).to_bytes(8,"little").hex()
 rows[1].update(variant="separator-no-advance",wrong_return_code=0,wrong_roots_after=changed)
 changed=dict(rows[2]["roots"]);changed["cursor"]=MASK.to_bytes(8,"little").hex()
 rows[2].update(variant="separator-drop-final-token",wrong_return_code=MASK,wrong_roots_after=changed)
 return rows
def literal_checks():
 checks=[
  (search("literal-no-read",b"",MASK,0),0),
  (search("literal-count",b"ab\0",122,1),1),
  (search("literal-nul",b"ab\0",122,MASK),2),
  (search("literal-missing",b"ab",122,MASK),BAD),
  (separate("literal-empty",b"\0",b"",0),0),
  (separate("literal-null",b"",b"",MASK),MASK),
  (separate("literal-empty-delimiter",b"abc\0",b"\0",0),0),
  (separate("literal-needed-delimiter",b"a\0",b"",0),BAD),
  (separate("literal-high-cursor",b"a\0",b",\0",(1<<32)),BAD),
 ]
 for case,value in checks:
  if expected(case)["return_code"]!=value:raise ValueError("Literal mismatch: "+case["id"])
 for case in controls():
  correct=expected(case)
  if (correct["return_code"],correct["roots_after"])==(case["wrong_return_code"],case["wrong_roots_after"]):
   raise ValueError("Wrong variant is not distinguishing")
 return len(checks)
