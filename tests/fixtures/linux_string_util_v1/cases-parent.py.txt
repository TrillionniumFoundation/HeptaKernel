#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-slice/quote-parity models for bounded command-line helpers.

No HIA parser, compiler or native library is imported. Complete enclosing roots,
view offsets and raw u64 lengths are explicit. KUnit sequences reuse their roots.
"""
from __future__ import annotations
import hashlib,itertools,json,re
from functools import lru_cache
from pathlib import Path
MASK64=(1<<64)-1
BAD_SHAPE=(-256)&MASK64
PARSE="native_linux_parse_option_str_v1"
NEXT="native_linux_next_arg_v1"
EXPORTS=(PARSE,NEXT)
ROOT=Path(__file__).resolve().parents[1]
VECTORS=ROOT/"tests/fixtures/linux_cmdline_helpers_v1/original-helper-test-vectors.json"
VECTORS_SHA="7fae7ae0e9b362cc38f59f21dbd35d8ee8c695b4068aee316222ceb523bb9405"
def require(condition,message):
 if not condition:raise ValueError(message)
def u64(value):
 require(type(value) is int and 0<=value<=MASK64,"Exact full-width u64 required")
 return value
def poison(size,seed=0):
 require(type(size) is int and 0<=size<=8192,"Bounded poison size")
 return bytes(((index*73+seed*29+0xa5)&255) for index in range(size))
@lru_cache(maxsize=1)
def vectors():
 raw=VECTORS.read_bytes()
 require(hashlib.sha256(raw).hexdigest()==VECTORS_SHA,"Frozen original vector extraction changed")
 result=json.loads(raw)
 require(result["static_next_arg_calls"]==7 and len(result["groups"])==3,"Original group inventory changed")
 require(len(result["ctype"]["full_256_flags"])==256,"Incomplete original ctype table")
 return result
def spaces():
 data=vectors()["ctype"]
 return frozenset(index for index,flags in enumerate(data["full_256_flags"]) if flags&data["space_mask"])
def model(export,first,second,first_length=None,second_length=None,first_offset=0,second_offset=0):
 require(export in EXPORTS and type(first) is bytes and type(second) is bytes,"Complete binary roots and known entry required")
 for off,data in ((first_offset,first),(second_offset,second)):
  require(type(off) is int and 0<=off<=len(data),"View base outside complete enclosing root")
 if first_length is None:first_length=len(first)-first_offset
 if second_length is None:second_length=len(second)-second_offset
 u64(first_length);u64(second_length)
 result=dict(return_code=BAD_SHAPE,first_after_hex=first.hex(),second_after_hex=second.hex(),
             original_entries=0,ordered_stores=[],parameter_offset=None,value_offset=None)
 shape=(1<=first_length<=4096 and (1 if export==PARSE else 16)<=second_length<=4096)
 if not shape:return result
 require(first_offset+first_length<=len(first) and second_offset+second_length<=len(second),
         "Admitted model views must be completely resident in the supplied roots")
 span=first[first_offset:first_offset+first_length];nul=span.find(b"\0")
 if nul<0:return result
 if export==PARSE:
  option_view=second[second_offset:second_offset+second_length];option_nul=option_view.find(b"\0")
  if option_nul<0:return result
  text=span[:nul];option=option_view[:option_nul];cursor=0;answer=0
  while cursor<len(text):
   matched=text.startswith(option,cursor)
   continuation=cursor+len(option) if matched else cursor
   if matched and (continuation==len(text) or text[continuation:continuation+1]==b","):
    answer=1;break
   comma=text.find(b",",continuation)
   cursor=len(text) if comma<0 else comma+1
  result.update(return_code=answer,original_entries=1)
  return result
 # Select a token from immutable byte positions and quote-prefix parity.
 # This is intentionally independent of the HIA's block-by-block scan state.
 text=span[:nul];base=int(text[:1]==b'"');region=text[base:]
 quote_prefix=[0]+list(itertools.accumulate(int(value==34) for value in region))
 whitespace=spaces()
 stop_relative=next((at for at,value in enumerate(region)
                     if value in whitespace and (base+quote_prefix[at])%2==0),len(region))
 stop=base+stop_relative;token=region[:stop_relative]
 equals=token.find(b"=",1)  # Position0 remains the original equals==0 sentinel.
 root=bytearray(first);out=bytearray(second);stores=[]
 def argument(index):
  return root[first_offset+index]
 def zero(index):
  position=first_offset+index
  require(0<=index<=nul,"Independent write exceeds original first NUL")
  stores.append(dict(root="first",offset=index,allocation_offset=position,before=root[position],after=0))
  root[position]=0
 value=MASK64
 if equals>=1:
  zero(base+equals);value=base+equals+1
  if argument(value)==34:
   value+=1
   require(stop>base,"Value quote implies a nonempty token")
   if argument(stop-1)==34:zero(stop-1)
 if base and stop_relative>0 and argument(stop-1)==34:zero(stop-1)
 if argument(stop):
  zero(stop);cursor=stop+1
 else:cursor=stop
 cursor=next((at for at in range(cursor,nul+1) if argument(at) not in whitespace),nul)
 packed=base.to_bytes(8,"little")+value.to_bytes(8,"little")
 for index,byte in enumerate(packed):
  position=second_offset+index
  stores.append(dict(root="second",offset=index,allocation_offset=position,before=out[position],after=byte))
  out[position]=byte
 result.update(return_code=cursor,first_after_hex=bytes(root).hex(),second_after_hex=bytes(out).hex(),
               original_entries=1,ordered_stores=stores,parameter_offset=base,value_offset=value)
 return result
def expected(case):
 return model(case["export"],bytes.fromhex(case["first_hex"]),bytes.fromhex(case["second_hex"]),
              case["first_length"],case["second_length"],case["first_offset"],case["second_offset"])
def make_case(label,family,export,first,second,*,first_length=None,second_length=None,first_offset=0,second_offset=0):
 require(type(first) is bytes and type(second) is bytes,"Case roots must be bytes")
 return dict(id=label,family=family,export=export,first_hex=first.hex(),second_hex=second.hex(),
             first_length=len(first)-first_offset if first_length is None else first_length,
             second_length=len(second)-second_offset if second_length is None else second_length,
             first_offset=first_offset,second_offset=second_offset)
def literal_checks():
 checks=[]
 def parse(a,b,wanted):
  row=make_case("literal-parse-%03d"%len(checks),"literal",PARSE,a+b"\0",b+b"\0")
  got=expected(row);require(got["return_code"]==wanted,"Literal parse boundary mismatch")
  checks.append(dict(case=row,expected_return=wanted,observed=got))
 for a,b,wanted in (
  (b"",b"",0),(b",",b"",1),(b"a,",b"",0),(b"a,,b",b"",1),
  (b"a,a,a,",b"a,a,",0),(b"a,a,",b"a,a,",1),(b"a,b",b"a",1),
  (b"foobar",b"foo",0),(b"foo=1",b"foo",0),(b" foo",b"foo",0),
  (b"foo,bar",b"bar",1),(b"Foo",b"foo",0),(b"foo",b"foo",1)):
  parse(a,b,wanted)
 def nxt(raw,cursor,param,value,after):
  row=make_case("literal-next-%03d"%len(checks),"literal",NEXT,raw,poison(23))
  got=expected(row)
  require((got["return_code"],got["parameter_offset"],got["value_offset"],got["first_after_hex"])==
          (cursor,param,value,after.hex()),"Literal next_arg offsets/writes mismatch")
  require(bytes.fromhex(got["second_after_hex"])[16:]==poison(23)[16:],"Literal retained metadata tail")
  checks.append(dict(case=row,expected_return=cursor,expected_parameter=param,expected_value=value,
                     expected_first_after_hex=after.hex(),observed=got))
 nxt(b"\0",0,0,MASK64,b"\0")
 nxt(b'"\0',1,1,MASK64,b'"\0')
 nxt(b'""\0',2,1,MASK64,b'"\0\0')
 nxt(b'"foo"\0',5,1,MASK64,b'"foo\0\0')
 nxt(b"=x\0",2,0,MASK64,b"=x\0")
 nxt(b"==x\0",3,0,2,b"=\0x\0")
 nxt(b"a=b c\0",4,0,2,b"a\0b\0c\0")
 nxt(b"  a\0",2,0,MASK64,b"\0 a\0")
 nxt(b"a\xa0b\0",2,0,MASK64,b"a\0b\0")
 nxt(b"a\x85b\0",3,0,MASK64,b"a\x85b\0")
 nxt(b'a="b c" d\0',8,0,3,b"a\0\"b c\0\0d\0")
 nxt(b'"a=b"\0',5,1,3,b'"a\0b\0\0')
 nxt(b'a="\0',3,0,3,b'a\0\0\0')
 nxt(b'a\\" b\0',5,0,MASK64,b'a\\" b\0')
 return checks
def original_sequences():
 return vectors()["groups"]
def sequence_models():
 result=[]
 for group in original_sequences():
  root=bytes.fromhex(group["input_hex"]);metadata=poison(24,len(result));cursor=0;calls=[]
  for step,literal in enumerate(group["calls"]):
   case=make_case(group["name"]+"-%d"%step,"original-KUnit-sequential",NEXT,root,metadata,
                  first_offset=cursor,first_length=len(root)-cursor)
   observed=expected(case);after=bytes.fromhex(observed["first_after_hex"])
   def cstring(index):return after[index:after.index(0,index)].decode("ascii")
   require(cstring(cursor+observed["parameter_offset"])==literal["param"],"Original parameter vector differs")
   value=observed["value_offset"]
   require((None if value==MASK64 else cstring(cursor+value))==literal["value"],"Original value vector differs")
   new_cursor=cursor+observed["return_code"]
   require(cstring(new_cursor)==literal["next"],"Original next vector differs")
   calls.append(dict(step=step,case=case,literal=literal,model=observed,allocation_cursor_before=cursor,allocation_cursor_after=new_cursor))
   root=after;metadata=bytes.fromhex(observed["second_after_hex"]);cursor=new_cursor
  result.append(dict(name=group["name"],input_hex=group["input_hex"],calls=calls))
 require(sum(len(row["calls"]) for row in result)==7,"Original sequential call count changed")
 return result
def cases():
 result=[]
 def add(family,export,first,second,**kwargs):
  result.append(make_case("case-%05d"%len(result),family,export,first,second,**kwargs))
 for record in literal_checks():
  case=dict(record["case"]);case["id"]="case-%05d"%len(result);case["family"]="explicit-literal";result.append(case)
 small=[b""]+[bytes(values) for length in (1,2,3) for values in itertools.product(b"ab,",repeat=length)]
 for captured in small:
  for option in small:add("short-comma-grammar",PARSE,captured+b"\0",option+b"\0")
 alphabet=(97,44,61,34,92,32,160)
 for length in range(4):
  for values in itertools.product(alphabet,repeat=length):
   add("short-quote-equals-space-grammar",NEXT,bytes(values)+b"\0",poison(23,len(result)))
 for value in range(256):
  byte=bytes([value])
  for captured,option in ((b"a"+byte+b",b\0",b"a"+byte+b"\0"),
                          (b"a,"+byte+b",tail\0",byte+b"\0"),
                          (byte+b"x\0",b"x\0")):
   add("all-byte-parse-positions",PARSE,captured,option)
  for captured in (byte+b"x=1\0",b"a"+byte+b"b\0",b"a="+byte+b"b\0",
                   b'"a'+byte+b'b"\0',b"a=b "+byte+b"x\0"):
   add("all-byte-next-positions",NEXT,captured,poison(16+(value%8),len(result)))
 for size in (1,2,15,16,17,255,256,257,4095,4096):
  span=b"a"*(size-1)+b"\0"
  add("long-resident-input",PARSE,span,span)
  add("long-resident-input",PARSE,span,b"b\0")
  add("long-resident-input",NEXT,span,poison(17,len(result)))
  add("long-missing-NUL",PARSE,b"a"*size,b"a\0")
  add("long-missing-NUL",NEXT,b"a"*size,poison(16,len(result)))
  add("NUL-outside-declared-input",PARSE,b"a"*size+b"\0",b"a\0",first_length=size)
  add("NUL-outside-declared-input",NEXT,b"a"*size+b"\0",poison(16,len(result)),first_length=size)
 for pairs in (16,64,256,2047):
  captured=b"a,"*pairs+b"a\0";option=b"a,"*(pairs//2)+b"b\0"
  add("quadratic-repeated-prefix-mismatch",PARSE,captured,option)
 for first,second in ((b"a,a,a,\0",b"a,a,\0"),(b"a,a,b,\0",b"a,b,\0"),
                      (b",,,\0",b",,\0"),(b"a,,b\0",b"\0"),(b"a,\0",b"\0"),
                      (b"a,b,c\0",b"a,b\0"),(b"a,b,c\0",b"b,c\0")):
  add("comma-containing-candidate-continuation",PARSE,first,second)
 # Full raw length values are retained even when the first shape check rejects.
 lengths=(0,1,15,16,17,4095,4096,4097,1<<32,(1<<32)|1,1<<63,MASK64)
 for export in EXPORTS:
  for axis in ("first","second"):
   for declared in lengths:
    first=b"a\0";second=b"a\0" if export==PARSE else poison(23,len(result))
    kwargs={}
    if axis=="first":
     first=(b"a"*(declared-1)+b"\0" if 1<=declared<=4096 else b"a\0")
     kwargs["first_length"]=declared
    else:
     second=((b"a"*(declared-1)+b"\0" if export==PARSE else poison(declared,len(result)))
             if 1<=declared<=4096 else (b"a\0" if export==PARSE else poison(23,len(result))))
     kwargs["second_length"]=declared
    add("raw-u64-declared-"+axis+"-length",export,first,second,**kwargs)
 for size in (1,15,4095,4096):
  add("NUL-outside-declared-option",PARSE,b"a\0",b"a"*size+b"\0",second_length=size)
 for alignment in range(8):
  for export,span,other in (
   (PARSE,b"a,a,a,\0\xffsuffix",b"a,a,\0unused"),(PARSE,b"a,,b\0",b"\0after"),
   (NEXT,b'a="b c" d\0suffix',poison(23,alignment)),(NEXT,b'"\0suffix',poison(16,alignment))):
   left=poison(alignment,23);right=poison(7-alignment,41)
   add("enclosing-roots-view-offsets",export,left+span+poison(9,51),right+other+poison(11,71),
       first_offset=len(left),second_offset=len(right),first_length=len(span),second_length=len(other))
 # Deterministic local LCG; independent of Python's random module/version.
 state=0x6c696e75
 def random32():
  nonlocal state
  state=(1664525*state+1013904223)&0xffffffff
  return state
 pool=b'aAbB,="\\ \t\xa0\x85\xff012-_' 
 for index in range(1024):
  length=random32()%80
  raw=bytes(pool[random32()%len(pool)] for _ in range(length))
  if index%2:
   add("fixed-random-next",NEXT,raw+b"\0"+bytes([random32()&255,0xff]),poison(16+random32()%25,index))
  else:
   start=random32()%(len(raw)+1);end=start+random32()%(len(raw)-start+1)
   option=raw[start:end] if index%4 else bytes(pool[random32()%len(pool)] for _ in range(random32()%12))
   add("fixed-random-parse",PARSE,raw+b"\0"+b"\xfeignored",option+b"\0"+b"\xffignored")
 require(len(result)<10000 and len({r["id"] for r in result})==len(result),"Case bound/identities")
 return result
def controls():
 rows=[]
 def add(variant,export,first,second,wrong_return,wrong_first,wrong_second):
  row=make_case("incorrect-"+variant,"incorrect-template-witness",export,first,second)
  row.update(variant=variant,wrong_return_code=wrong_return,
             wrong_first_after_hex=wrong_first.hex(),wrong_second_after_hex=wrong_second.hex())
  correct=expected(row)
  require((correct["return_code"],correct["first_after_hex"],correct["second_after_hex"])!=
          (wrong_return,wrong_first.hex(),wrong_second.hex()),"Wrong witness does not distinguish")
  rows.append(row)
 add("prefix-boundary-dropped",PARSE,b"foobar\0",b"foo\0",1,b"foobar\0",b"foo\0")
 initial=poison(23)
 absent=(0).to_bytes(8,"little")+MASK64.to_bytes(8,"little")+initial[16:]
 add("nbsp-not-space",NEXT,b"a\xa0b\0",initial,3,b"a\xa0b\0",absent)
 quoted=(1).to_bytes(8,"little")+MASK64.to_bytes(8,"little")+initial[16:]
 add("closing-quote-retained",NEXT,b'"foo"\0',initial,5,b'"foo"\0',quoted)
 return rows
def reuse_sequences():
 # Caller input updates occur between calls; metadata root is never reset.
 return [
  dict(name="parse-success-refusal-recovery",export=PARSE,initial_first_hex=b"a,\0xxxxx".hex(),initial_second_hex=b"a\0tail".hex(),
       updates=[None,b"xxxxxxxx".hex(),b"a,a\0xxxx".hex()]),
  dict(name="next-success-refusal-recovery",export=NEXT,initial_first_hex=b"a=b\0xxxx".hex(),initial_second_hex=poison(24,17).hex(),
       updates=[None,b"xxxxxxxx".hex(),b'c="d"\0xx'.hex()])]
def selfcheck():
 literals=literal_checks();rows=cases();wrong=controls();original=sequence_models()
 families={};returns={};admitted=0;max_arg_stores=0
 for row in rows:
  result=expected(row);families[row["family"]]=families.get(row["family"],0)+1
  returns[str(result["return_code"])]=returns.get(str(result["return_code"]),0)+1
  admitted+=result["original_entries"]
  first=bytes.fromhex(row["first_hex"]);second=bytes.fromhex(row["second_hex"])
  after0=bytes.fromhex(result["first_after_hex"]);after1=bytes.fromhex(result["second_after_hex"])
  require(len(first)==len(after0) and len(second)==len(after1),"Model resized a complete root")
  if result["original_entries"]==0:
   require(first==after0 and second==after1 and not result["ordered_stores"],"Model refusal changed data")
  if row["export"]==PARSE:require(first==after0 and second==after1,"Readonly parse mutated a root")
  else:
   stores=[x for x in result["ordered_stores"] if x["root"]=="first"]
   max_arg_stores=max(max_arg_stores,len(stores))
   require(len(stores)<=3 and all(s["after"]==0 for s in stores),"Original argument-write bound")
   if result["original_entries"]:
    require([x["offset"] for x in result["ordered_stores"] if x["root"]=="second"]==list(range(16)),"Metadata store order")
    nul=first[row["first_offset"]:row["first_offset"]+row["first_length"]].index(0)
    require(0<=result["return_code"]<=nul and 0<=result["parameter_offset"]<=nul,"Model cursor outside firstNUL")
    require(result["value_offset"]==MASK64 or 0<=result["value_offset"]<=nul,"Model value outside firstNUL")
 for seq in reuse_sequences():
  first=bytes.fromhex(seq["initial_first_hex"]);second=bytes.fromhex(seq["initial_second_hex"])
  for update in seq["updates"]:
   if update is not None:
    new=bytes.fromhex(update);require(len(first)==len(new),"Reuse input allocation changed size");first=new
   observed=model(seq["export"],first,second);first=bytes.fromhex(observed["first_after_hex"]);second=bytes.fromhex(observed["second_after_hex"])
 return dict(status="PASS_INDEPENDENT_MODEL_ONLY",ordinary_cases=len(rows),incorrect_witnesses=len(wrong),
             literal_checks=len(literals),original_KUnit_groups=3,original_KUnit_sequential_calls=7,
             same_allocation_extra_sequences=2,same_allocation_extra_calls=6,caller_input_updates=4,
             model_admissions=admitted,families=families,returns=returns,maximum_argument_stores=max_arg_stores,
             space_bytes=sorted(spaces()),source_interpretation_calls=0,compiler_calls=0,native_calls=0,original_C_calls=0,
             whole_C_functions_executed=False)
