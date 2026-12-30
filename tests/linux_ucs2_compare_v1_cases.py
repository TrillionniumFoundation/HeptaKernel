#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent immutable unsigned-LE16 prefix model for fixed ucs2_strncmp.

The first unequal or zero pair in a bounded zipped prefix determines the answer.
This model does not import the HIA author or interpreter. Original entry counts
and inspected pairs are predictions, not observations of original C.
"""
from __future__ import annotations
import hashlib,json,struct
from functools import lru_cache
from pathlib import Path
MASK64=(1<<64)-1
MAX_VIEW=(1<<63)-1
BAD_SHAPE=(-256)&MASK64
NEGATIVE=MASK64
EXPORT="native_linux_ucs2_strncmp_v1"
EXPORTS=(EXPORT,)
ROOT=Path(__file__).resolve().parents[1]
VECTORS=ROOT/"tests/fixtures/linux_ucs2_compare_v1/literal-vectors.json"
VECTORS_SHA="c6ce3a30b16f03a0ef585e80eddd11e62d1bb8be18e7d383302069bd36f69b90"
ALIAS_VECTORS=ROOT/"tests/fixtures/linux_ucs2_compare_v1/readonly-alias-vectors.json"
ALIAS_VECTORS_SHA="fab75f285c972423aa2a9ca8d53fb0fdff0fc56d0b062aa9ae63d96f131f5cc4"
CASE_FIELDS=("id","family","export","first_hex","second_hex","first_length","second_length","first_offset","second_offset","raw_count")
def require(condition,message):
 if not condition:raise ValueError(message)
def exact_u64(value):
 require(type(value) is int and 0<=value<=MASK64,"Exact complete u64 required")
 return value
def unit_bytes(units):return b"".join(struct.pack("<H",value) for value in units)
def model(left,right,raw_count,declared_lengths=None):
 require(type(left) is bytes and type(right) is bytes,"Complete source byte views required")
 count=exact_u64(raw_count)
 lengths=declared_lengths if declared_lengths is not None else {"first":len(left),"second":len(right)}
 require(type(lengths) is dict and set(lengths)=={"first","second"},"Two declared length fields required")
 n=exact_u64(lengths["first"]);m=exact_u64(lengths["second"])
 answer=dict(return_code=BAD_SHAPE,first_after_hex=left.hex(),second_after_hex=right.hex(),
             original_entries=0,pairs_inspected=0)
 if n>MAX_VIEW or m>MAX_VIEW or n&1 or m&1:return answer
 require(n==len(left) and m==len(right),"Metadata-admitted views must be fully resident")
 a=struct.unpack("<"+"H"*(n//2),left);b=struct.unpack("<"+"H"*(m//2),right)
 available=min(count,len(a),len(b))
 prefix=tuple(zip(a[:available],b[:available],strict=True))
 event=next((i for i,(x,y) in enumerate(prefix) if x!=y or x==0),None)
 if event is not None:
  x,y=prefix[event]
  answer.update(return_code=((x>y)-(x<y))&MASK64,original_entries=1,pairs_inspected=event+1)
 else:
  answer["pairs_inspected"]=available
  if count<=available:answer.update(return_code=0,original_entries=1)
 return answer
def make_case(identifier,family,left,right,count,*,first_offset=0,second_offset=0,first_length=None,second_length=None):
 return dict(id=identifier,family=family,export=EXPORT,first_hex=left.hex(),second_hex=right.hex(),
  first_length=len(left)-first_offset if first_length is None else first_length,
  second_length=len(right)-second_offset if second_length is None else second_length,
  first_offset=first_offset,second_offset=second_offset,raw_count=count)
def case_inputs(case,control=False):
 fields=set(CASE_FIELDS)
 if control:fields|={"variant","wrong_return_code","wrong_first_after_hex","wrong_second_after_hex"}
 require(type(case) is dict and set(case)==fields,"Exact case field set required")
 require(case["export"]==EXPORT and type(case["id"]) is str and case["id"] and
         type(case["family"]) is str and case["family"],"Known entry and case labels required")
 roots=[]
 for name in ("first","second"):
  text=case[name+"_hex"];require(type(text) is str and bytes.fromhex(text).hex()==text,"Canonical complete root hex")
  raw=bytes.fromhex(text);roots.append(raw)
  offset=case[name+"_offset"]
  require(type(offset) is int and 0<=offset<=len(raw),"View base outside root")
  exact_u64(case[name+"_length"])
 exact_u64(case["raw_count"])
 if control:
  exact_u64(case["wrong_return_code"])
  for name,raw in zip(("first","second"),roots,strict=True):
   value=case["wrong_"+name+"_after_hex"]
   require(type(value) is str and bytes.fromhex(value).hex()==value and len(bytes.fromhex(value))==len(raw),"Exact wrong complete root")
 return roots
def expected(case):
 first,second=case_inputs(case,"variant" in case)
 a=case["first_offset"];b=case["second_offset"];n=case["first_length"];m=case["second_length"]
 result=model(first[a:a+n],second[b:b+m],case["raw_count"],{"first":n,"second":m})
 result["first_after_hex"]=first.hex();result["second_after_hex"]=second.hex()
 return result
def original_entries(case):return expected(case)["original_entries"]
def read_vectors():
 raw=VECTORS.read_bytes();require(hashlib.sha256(raw).hexdigest()==VECTORS_SHA,"Frozen independent literals changed")
 result=json.loads(raw);require(result["schema"]=="heptakernel.linux-ucs2-compare-independent-literals.v1","Wrong literal schema")
 return result
def literal_cases():
 vectors=read_vectors()
 for row in vectors["rows"]:
  yield make_case("literal/"+row["name"],"explicit-literal",bytes.fromhex(row["left_hex"]),
                  bytes.fromhex(row["right_hex"]),int(row["count_decimal"]))
 for row in vectors["raw_metadata_literals"]:
  yield make_case("literal/"+row["name"],"explicit-metadata-refusal",bytes.fromhex(row["left_hex"]),
                  bytes.fromhex(row["right_hex"]),int(row["count_decimal"]),
                  first_length=int(row["left_length_decimal"]),second_length=int(row["right_length_decimal"]))
@lru_cache(maxsize=1)
def cases():
 rows=list(literal_cases())
 def add(family,left,right,count,**geometry):
  rows.append(make_case("case-%05d"%len(rows),family,left,right,count,**geometry))
 values=(0,1,127,128,255,256,257,2047,2048,32767,32768,55295,55296,56319,56320,57343,57344,65534,65535)
 for a in values:
  for b in values:
   for count in (0,1,MASK64):
    add("unsigned16-ordering-and-zero",unit_bytes([a,0]),unit_bytes([b,0]),count)
 for position in (0,1,2,7,31,127,1023):
  for a,b in ((1,65535),(65535,1),(32768,32767),(256,255),(0,65),(65,0),(55296,56320)):
   left=unit_bytes([0x1234]*position+[a,0]);right=unit_bytes([0x1234]*position+[b,0])
   for count in (position,position+1,position+2,MASK64):
    add("long-equal-prefix-first-event",left,right,count)
  add("zero-stops-before-distinct-tail",unit_bytes([0x1234]*position+[0,65535]),
      unit_bytes([0x1234]*position+[0,1]),MASK64)
 choices=((),(65,),(65,66),(65,0),(0,),(66,),(65,66,0))
 for a in choices:
  for b in choices:
   for count in (0,1,2,3,4,1<<32,MASK64):
    add("early-stop-versus-required-shortage",unit_bytes(a),unit_bytes(b),count)
 for side in ("first","second"):
  for length in (1,3,MAX_VIEW,MAX_VIEW+1,MASK64):
   for count in (0,1,MASK64):
    add("raw-metadata-no-access",b"",b"",count,**{side+"_length":length})
 for a in range(8):
  for b in range(8):
   left=b"\x91"*a+unit_bytes([256,65535,0])+b"\x17\x28\x39"
   right=b"\xa3"*b+unit_bytes([256,65534,0])+b"\x51\x62\x73"
   for count in (0,1,2,MASK64):
    add("unaligned-views-complete-roots",left,right,count,first_offset=a,second_offset=b,first_length=6,second_length=6)
 require(len({row["id"] for row in rows})==len(rows),"Duplicate case label")
 return tuple(rows)
def controls():
 rows=[]
 case=make_case("wrong/count-low32-only","single-site-wrong",unit_bytes([1]),unit_bytes([2]),1<<32)
 rows.append(dict(case,variant="count-low32-only",wrong_return_code=0,wrong_first_after_hex=case["first_hex"],wrong_second_after_hex=case["second_hex"]))
 case=make_case("wrong/unit-high-shift-zero","single-site-wrong",unit_bytes([256]),unit_bytes([255]),1)
 rows.append(dict(case,variant="unit-high-shift-zero",wrong_return_code=NEGATIVE,wrong_first_after_hex=case["first_hex"],wrong_second_after_hex=case["second_hex"]))
 case=make_case("wrong/zero-test-inverted","single-site-wrong",unit_bytes([0,1]),unit_bytes([0,2]),2)
 rows.append(dict(case,variant="zero-test-inverted",wrong_return_code=NEGATIVE,wrong_first_after_hex=case["first_hex"],wrong_second_after_hex=case["second_hex"]))
 return tuple(rows)
def reuse_sequences():
 left=unit_bytes([65,66,0]);right=unit_bytes([65,67,0])
 steps=[
  dict(raw_count=1,update={},expected_return=0),
  dict(raw_count=MASK64,update={},expected_return=NEGATIVE),
  dict(raw_count=MASK64,update={"second":unit_bytes([65,66,0]).hex()},expected_return=0),
  dict(raw_count=3,update={"first":unit_bytes([65,66,65535]).hex()},expected_return=1),
  dict(raw_count=2,update={},expected_return=0),
  dict(raw_count=4,update={"second":unit_bytes([65,66,65535]).hex()},expected_return=BAD_SHAPE),
  dict(raw_count=3,update={},expected_return=0),
  dict(raw_count=0,update={},expected_return=0)]
 return (dict(name="early-stop-repair-shortage-reuse",initial_first_hex=left.hex(),initial_second_hex=right.hex(),steps=steps),)
def reuse_case(spec,step,first,second,index):
 return make_case("reuse/"+spec["name"]+"/"+str(index),"same-source-allocation",first,second,step["raw_count"])
def alias_specs():
 raw=ALIAS_VECTORS.read_bytes()
 require(hashlib.sha256(raw).hexdigest()==ALIAS_VECTORS_SHA,"Frozen readonly-alias literals changed")
 document=json.loads(raw)
 require(document["schema"]=="heptakernel.linux-ucs2-compare-readonly-alias-literals.v1" and
         document["physical_backend_count_per_case"]==1,"Wrong shared-backend literal contract")
 rows=document["rows"]
 require(type(rows) is list and len(rows)==16 and len({row["name"] for row in rows})==16,"Exact alias literal inventory required")
 fields={"name","backend_hex","first_offset","first_length_decimal","second_offset","second_length_decimal",
         "count_decimal","return_decimal","pairs_decimal","basis"}
 for row in rows:
  require(type(row) is dict and set(row)==fields,"Exact readonly-alias literal fields required")
  require(type(row["name"]) is str and row["name"] and type(row["basis"]) is str and row["basis"],"Alias literal labels")
  raw=bytes.fromhex(row["backend_hex"])
  require(type(row["backend_hex"]) is str and raw.hex()==row["backend_hex"],"Canonical shared backend bytes")
  for key in ("first_length_decimal","second_length_decimal","count_decimal","return_decimal","pairs_decimal"):
   value=row[key]
   require(type(value) is str and value==str(int(value)),"Exact decimal alias metadata required")
   exact_u64(int(value))
  for key in ("first_offset","second_offset"):
   require(type(row[key]) is int and 0<=row[key]<=len(raw),"Alias view base outside physical backend")
 return tuple(rows)
def alias_case(spec):
 # Immutable values feed only the independent oracle. The evaluator separately
 # passes the SAME Allocation object twice; these values do not prove aliasing.
 backend=bytes.fromhex(spec["backend_hex"])
 return make_case("alias/"+spec["name"],"readonly-shared-backend",backend,backend,int(spec["count_decimal"]),
  first_offset=spec["first_offset"],second_offset=spec["second_offset"],
  first_length=int(spec["first_length_decimal"]),second_length=int(spec["second_length_decimal"]))
def preflight():
 vectors=read_vectors();specs=vectors["rows"]+vectors["raw_metadata_literals"];checked=[]
 for spec,case in zip(specs,literal_cases(),strict=True):
  result=expected(case)
  require(result["return_code"]==int(spec["return_decimal"]),"Explicit literal differs: "+spec["name"])
  require(result["first_after_hex"]==case["first_hex"] and result["second_after_hex"]==case["second_hex"],"Readonly literal root changed")
  checked.append(dict(name=spec["name"],return_code=result["return_code"],pairs_inspected=result["pairs_inspected"]))
 alias_checked=[]
 for spec in alias_specs():
  case=alias_case(spec);result=expected(case)
  require(result["return_code"]==int(spec["return_decimal"]) and result["pairs_inspected"]==int(spec["pairs_decimal"]),
          "Readonly alias literal differs: "+spec["name"])
  require(result["first_after_hex"]==spec["backend_hex"]==result["second_after_hex"],"Readonly alias model changed the backend")
  alias_checked.append(dict(name=spec["name"],return_code=result["return_code"],pairs_inspected=result["pairs_inspected"]))
 rows=cases()
 for row in rows:expected(row)
 for row in controls():
  result=expected(row)
  require((result["return_code"],result["first_after_hex"],result["second_after_hex"])!=
          (row["wrong_return_code"],row["wrong_first_after_hex"],row["wrong_second_after_hex"]),"Wrong witness not distinct")
 return dict(schema="heptakernel.ucs2-compare-independent-model-preflight.v1",status="PASS_MODEL_ONLY",
  cases=len(rows),literal_checks=checked,readonly_alias_literal_checks=alias_checked,wrong_witnesses=3,
  original_C_calls=0,HIA_interpretation_calls=0,native_calls=0,compiler_calls=0)
