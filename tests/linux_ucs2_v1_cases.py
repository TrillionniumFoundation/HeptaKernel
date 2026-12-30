#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent LE16 code-unit models for the five fixed Linux UCS-2 operations.

The conversion model joins per-unit Python UTF-8 encodings with surrogatepass,
then uses cumulative byte lengths and a periodic prefix for the original u32
index. It does not import or execute the HIA author or interpreter. Prediction
of original entry and ordered stores is not an observation of original C.
"""
from __future__ import annotations
import bisect,hashlib,itertools,json,struct
from functools import lru_cache
from pathlib import Path
MASK64=(1<<64)-1
MASK32=(1<<32)-1
MAX_VIEW=(1<<63)-1
BAD_SHAPE=(-256)&MASK64
STRNLEN="native_linux_ucs2_strnlen_v1"
STRLEN="native_linux_ucs2_strlen_v1"
STRSIZE="native_linux_ucs2_strsize_v1"
UTF8SIZE="native_linux_ucs2_utf8size_v1"
AS_UTF8="native_linux_ucs2_as_utf8_v1"
EXPORTS=(STRNLEN,STRLEN,STRSIZE,UTF8SIZE,AS_UTF8)
ROOT=Path(__file__).resolve().parents[1]
VECTORS=ROOT/"tests/fixtures/linux_ucs2_v1/literal-vectors.json"
VECTORS_SHA="d88ec0d85f5855de457a1595bd4e3a0b8d5cd850d09071221df6031c608adafd"
CASE_FIELDS=("id","family","export","first_hex","second_hex","first_length","second_length","first_offset","second_offset","raw_maxlength")
def require(condition,message):
 if not condition:raise ValueError(message)
def exact_u64(value):
 require(type(value) is int and 0<=value<=MASK64,"Exact complete u64 required")
 return value
def unit_bytes(units):
 return b"".join(struct.pack("<H",value) for value in units)
def prefix_scan(units,maximum):
 """Return (result, code units inspected, shortage); operate on an immutable list."""
 inspect=min(maximum,len(units))
 try:zero=units.index(0,0,inspect)
 except ValueError:zero=None
 if zero is not None:return zero,zero+1,False
 if maximum<=len(units):return maximum,maximum,False
 return BAD_SHAPE,len(units),True
def unit_encoding(value):
 require(type(value) is int and 1<=value<=65535,"One nonzero unsigned16 unit required")
 return chr(value).encode("utf-8","surrogatepass")
def encoded_prefix(units,limit,capacity):
 """Byte-string algebra; preserves the defined unsigned-int index wrap.

If limit>=2**32, the conversion index never reaches limit and repeats its
first2**32 code units until the byte budget stops it. The finite case never
cycles. Cumulative widths choose whole units only.
"""
 selected=units[:min(limit,1<<32)]
 pieces=[unit_encoding(value) for value in selected]
 cumulative=[0]
 for piece in pieces:cumulative.append(cumulative[-1]+len(piece))
 if not pieces:return b""
 full=b"".join(pieces)
 if limit>=1<<32:
  cycles,remainder=divmod(capacity,len(full))
  tail=bisect.bisect_right(cumulative,remainder)-1
  return full*cycles+full[:cumulative[tail]]
 end=bisect.bisect_right(cumulative,capacity)-1
 return full[:cumulative[end]]
def model(export,source,destination=b"",raw_maxlength=0,declared_lengths=None):
 require(export in EXPORTS and type(source) is bytes and type(destination) is bytes,"Known entry and complete byte views required")
 maximum=exact_u64(raw_maxlength)
 lengths=declared_lengths if declared_lengths is not None else {"first":len(source),"second":len(destination)}
 require(type(lengths) is dict and set(lengths)=={"first","second"},"Two declared length fields required")
 n=exact_u64(lengths["first"]);d=exact_u64(lengths["second"])
 if export!=AS_UTF8:require(destination==b"" and d==0,"Readonly entry has no destination")
 if export in (STRLEN,UTF8SIZE):require(maximum==0,"Unused maximum is zero in case representation")
 answer=dict(return_code=BAD_SHAPE,first_after_hex=source.hex(),second_after_hex=destination.hex(),
             original_entries=0,units_scanned=0,ordered_stores=[])
 if n>MAX_VIEW or n&1 or (export==AS_UTF8 and (d>MAX_VIEW or maximum>d)):return answer
 require(n==len(source) and d==len(destination),"Metadata-admitted views must be genuinely resident for their complete lengths")
 units=list(struct.unpack("<"+"H"*(n//2),source))
 cap=(maximum//2 if export==STRSIZE else maximum)
 if export in (STRLEN,UTF8SIZE):cap=MASK64
 count,scanned,shortage=prefix_scan(units,cap)
 answer["units_scanned"]=scanned
 if shortage:return answer
 answer["original_entries"]=1
 if export in (STRNLEN,STRLEN):answer["return_code"]=count
 elif export==STRSIZE:answer["return_code"]=2*count
 elif export==UTF8SIZE:answer["return_code"]=len(b"".join(unit_encoding(value) for value in units[:count]))
 else:
  data=encoded_prefix(units,count,maximum)
  require(len(data)<=maximum,"Independent whole-unit prefix exceeded capacity")
  output=bytearray(destination)
  writes=data+(b"\0" if len(data)<maximum else b"")
  for index,value in enumerate(writes):
   answer["ordered_stores"].append(dict(root="second",offset=index,allocation_offset=index,
                                      before=output[index],after=value))
   output[index]=value
  answer["return_code"]=len(data);answer["second_after_hex"]=bytes(output).hex()
 return answer
def make_case(identifier,family,export,source,destination=b"",maximum=0,*,first_offset=0,second_offset=0,first_length=None,second_length=None):
 return dict(id=identifier,family=family,export=export,first_hex=source.hex(),second_hex=destination.hex(),
  first_length=len(source)-first_offset if first_length is None else first_length,
  second_length=len(destination)-second_offset if second_length is None else second_length,
  first_offset=first_offset,second_offset=second_offset,raw_maxlength=maximum)
def case_inputs(case,control=False):
 fields=set(CASE_FIELDS)
 if control:fields|={"variant","wrong_return_code","wrong_first_after_hex","wrong_second_after_hex"}
 require(type(case) is dict and set(case)==fields,"Exact case field set required")
 require(type(case["id"]) is str and case["id"] and type(case["family"]) is str and case["family"],"Case labels required")
 require(case["export"] in EXPORTS,"Unknown entry")
 roots=[]
 for name in ("first","second"):
  text=case[name+"_hex"];require(type(text) is str and bytes.fromhex(text).hex()==text,"Canonical exact root hex")
  raw=bytes.fromhex(text);roots.append(raw)
  offset=case[name+"_offset"]
  require(type(offset) is int and 0<=offset<=len(raw),"View offset outside complete root")
  exact_u64(case[name+"_length"])
 exact_u64(case["raw_maxlength"])
 if case["export"]!=AS_UTF8:require(roots[1]==b"" and case["second_offset"]==case["second_length"]==0,"Readonly case has no second root")
 if control:
  exact_u64(case["wrong_return_code"])
  for name,raw in zip(("first","second"),roots,strict=True):
   value=case["wrong_"+name+"_after_hex"]
   require(type(value) is str and bytes.fromhex(value).hex()==value and len(bytes.fromhex(value))==len(raw),"Exact complete wrong root")
 return roots
def expected(case):
 first,second=case_inputs(case,"variant" in case)
 a=case["first_offset"];b=case["second_offset"];n=case["first_length"];d=case["second_length"]
 source=first[a:a+n];destination=second[b:b+d]
 result=model(case["export"],source,destination,case["raw_maxlength"],{"first":n,"second":d})
 result["first_after_hex"]=first.hex()
 after=bytes.fromhex(result["second_after_hex"])
 result["second_after_hex"]=(second[:b]+after+second[b+len(destination):]).hex()
 for row in result["ordered_stores"]:row["allocation_offset"]+=b
 return result
def original_entries(case):return expected(case)["original_entries"]
def read_vectors():
 raw=VECTORS.read_bytes();require(hashlib.sha256(raw).hexdigest()==VECTORS_SHA,"Frozen independent literals changed")
 result=json.loads(raw);require(result["schema"]=="heptakernel.linux-ucs2-independent-literals.v1","Wrong literal schema")
 return result
def literal_cases():
 for row in read_vectors()["rows"]:
  export="native_linux_ucs2_"+row["entry"]+"_v1"
  yield make_case("literal/"+row["name"],"explicit-literal",export,
    bytes.fromhex(row["source_hex"]),bytes.fromhex(row["destination_hex"]),int(row["maxlength_decimal"]))
@lru_cache(maxsize=1)
def cases():
 rows=list(literal_cases())
 def add(family,export,source,destination=b"",maximum=0,**geometry):
  rows.append(make_case("case-%05d"%len(rows),family,export,source,destination,maximum,**geometry))
 values=sorted(set(range(0,65536,257))|{1,127,128,255,256,2047,2048,32767,55295,55296,56319,56320,57343,57344,65534,65535})
 for value in values:
  source=unit_bytes([value,0,0x1234])
  for export,maximum in ((STRNLEN,1),(STRNLEN,MASK64),(STRLEN,0),(STRSIZE,3),(UTF8SIZE,0)):
   add("single-unit-all-classes",export,source,maximum=maximum)
  for maximum in range(5):
   add("whole-unit-capacity-and-NUL",AS_UTF8,source,bytes([0xa5])*7,maximum)
 sequences=([65,128,2048,55296,0],[0,65535,65534],[65,66,67],
            [55296,56320,0],[65534,65535,0],[256,0,65],[65,0,128])
 for units in sequences:
  source=unit_bytes(units)
  for maximum in (0,1,2,3,4,5,6,7,8,9,10,12,1<<32,MASK64):
   add("bounded-prefix-and-shortage",STRNLEN,source,maximum=maximum)
   add("byte-budget-floor",STRSIZE,source,maximum=maximum)
   add("conversion-pre-scan-and-capacity",AS_UTF8,source,b"\xa5"*16,maximum)
 for export in EXPORTS:
  for length in (1,3,MAX_VIEW,MAX_VIEW+1,MASK64):
   add("raw-source-shape-no-access",export,b"",b"" if export!=AS_UTF8 else b"\xa5",
       0,first_length=length)
 for length in (MAX_VIEW+1,MASK64):
  add("raw-destination-shape-no-access",AS_UTF8,b"\0\0",b"",0,second_length=length)
 for maximum in (1<<31,1<<32,1<<63,MASK64):
  add("full-u64-capacity-no-access",AS_UTF8,b"",b"\xa5",maximum)
 for maximum in (0,1,2,MASK64):
  add("zero-source-bounded",STRNLEN,b"",maximum=maximum)
  add("zero-source-byte-budget",STRSIZE,b"",maximum=maximum)
 for offset in range(8):
  source=bytes([0x91])*offset+unit_bytes([65,128,2048,0])+b"\xfe\xed"
  for maximum in (0,1,2,3,6,7,9):
   dest=bytes([0x83])*(7-offset)+b"\xa5"*10+b"\x17\x28"
   add("unaligned-view-with-whole-enclosing-roots",AS_UTF8,source,dest,maximum,
       first_offset=offset,first_length=8,second_offset=7-offset,second_length=10)
 for count in (31,127,1023):
  for value in (65,128,2048,55296):
   source=unit_bytes([value]*count+[0,0xbeef])
   add("long-resident-code-unit-prefix",UTF8SIZE,source)
   add("long-resident-byte-budget",AS_UTF8,source,b"\xa5"*(3*count+2),3*count+1)
 require(len({row["id"] for row in rows})==len(rows),"Duplicate case identity")
 return tuple(rows)
def controls():
 rows=[]
 case=make_case("wrong/strsize-unit-result","single-site-wrong",STRSIZE,unit_bytes([65,66,0]),maximum=4)
 rows.append(dict(case,variant="strsize-unit-result",wrong_return_code=2,wrong_first_after_hex=case["first_hex"],wrong_second_after_hex=""))
 case=make_case("wrong/three-byte-boundary","single-site-wrong",AS_UTF8,unit_bytes([2048,0]),b"\xa5"*3,3)
 rows.append(dict(case,variant="three-byte-boundary",wrong_return_code=2,wrong_first_after_hex=case["first_hex"],wrong_second_after_hex="c08000"))
 case=make_case("wrong/final-NUL-one","single-site-wrong",AS_UTF8,b"\0\0",b"\xa5",1)
 rows.append(dict(case,variant="final-NUL-one",wrong_return_code=0,wrong_first_after_hex=case["first_hex"],wrong_second_after_hex="01"))
 return tuple(rows)
def reuse_sequences():
 source=unit_bytes([65,128,2048,55296,0])
 replacement=unit_bytes([66,128,2048,55296,0])
 steps=[]
 for index,(maximum,result) in enumerate(((0,0),(1,1),(2,1),(3,3),(6,6),(10,9),(15,BAD_SHAPE),(14,9))):
  update={"first":replacement.hex()} if index==4 else ({"second":(b"\xa7"*14).hex()} if index==6 else {})
  steps.append(dict(export=AS_UTF8,raw_maxlength=maximum,update=update,expected_return=result))
 return (dict(name="conversion-prefix-capacity-NUL-reuse",initial_first_hex=source.hex(),
              initial_second_hex=(b"\xa5"*14).hex(),steps=steps),)
def reuse_case(spec,step,first,second,index):
 return make_case("reuse/"+spec["name"]+"/"+str(index),"same-source-allocation",step["export"],
                  first,second,step["raw_maxlength"])
def preflight():
 literals=[]
 for spec,case in zip(read_vectors()["rows"],literal_cases(),strict=True):
  result=expected(case)
  require(result["return_code"]==int(spec["return_decimal"]) and result["second_after_hex"]==spec["destination_after_hex"],"Explicit literal differs: "+spec["name"])
  literals.append(dict(name=spec["name"],return_code=result["return_code"],destination_after_hex=result["second_after_hex"]))
 # Complete one-unit range property, independent of the selected execution catalog.
 for value in range(1,65536):
  piece=unit_encoding(value)
  require(len(piece)==1+(value>=128)+(value>=2048),"UCS-2 width property differs")
  require(piece.decode("utf-8","surrogatepass")==chr(value),"Independent code-unit encoding round trip differs")
 rows=cases()
 for row in rows:expected(row)
 for row in controls():
  result=expected(row)
  require((result["return_code"],result["first_after_hex"],result["second_after_hex"])!=
          (row["wrong_return_code"],row["wrong_first_after_hex"],row["wrong_second_after_hex"]),"Wrong witness not distinct")
 return dict(schema="heptakernel.ucs2-independent-model-preflight.v1",status="PASS_MODEL_ONLY",
             cases=len(rows),literal_checks=literals,complete_nonzero_unit_width_checks=65535,
             symbolic_large_domain=read_vectors()["symbolic_large_domain"],wrong_witnesses=3,
             original_C_calls=0,HIA_interpretation_calls=0,native_calls=0,compiler_calls=0)
