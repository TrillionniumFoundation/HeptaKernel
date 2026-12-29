#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent segment/integer oracle and complete owned-byte get_options cases."""
from __future__ import annotations
import argparse,ast,hashlib,itertools,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
EXPORT="native_linux_get_options_v1"
EXPORTS=(EXPORT,)
MASK32=(1<<32)-1
MASK64=(1<<64)-1
INT_MIN=-(1<<31)
INT_MAX=(1<<31)-1
HIA_BAD_SHAPE=(-256)&MASK64
VARIANTS=("range-diff-wrap","drop-attempt-write","unsigned-count-guard")
ORIGINAL=ROOT/"tests/linux_reference/cmdline_options_v1_locked/lib/tests/cmdline_kunit.c"
VECTORS=ROOT/"tests/fixtures/linux_cmdline_options_v1/original-options-test-vectors.json"
ORIGINAL_SHA="84f38a99a481f078a93240be12fb3975fca69fca1e8cf22d78dace6a66258ed8"
ORIGINAL_GIT="12b85f255b651c2acfb54d8dfdf7991563a6fc8a"
DECIMAL=re.compile(rb"[0-9]+")
OCTAL=re.compile(rb"0[0-7]*")
HEXADECIMAL=re.compile(rb"0[xX][0-9a-fA-F]+")
def require(ok,message):
 if not ok:raise ValueError(message)
def s32(value):
 value&=MASK32
 return value if value<1<<31 else value-(1<<32)
def identity(path):
 raw=Path(path).read_bytes()
 return dict(path=str(Path(path).resolve()),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def canonical(value):return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode("utf-8")
def require_arguments(export,captured,raw_nints,initial_output):
 require(export==EXPORT,"Unknown options export")
 require(type(captured) is bytes and type(initial_output) is bytes,"Complete owned byte roots required")
 require(type(raw_nints) is int and 0<=raw_nints<=MASK64,"raw_nints must retain its complete u64 value")
def shape(captured,raw_nints,initial_output):
 n=s32(raw_nints)
 return (len(captured)<=4096 and 4<=len(initial_output)<=4096 and
         (n<=0 or n<=len(initial_output)//4))
def admission(captured,raw_nints,initial_output):
 if not shape(captured,raw_nints,initial_output):return False
 n=s32(raw_nints)
 return n<0 or n==1 or (len(captured)>=1 and b"\0" in captured)
def number(segment,position):
 """Regex prefix selection plus exact int; independent of HIA digit loops."""
 start=position
 negative=segment[position:position+1]==b"-"
 if negative:position+=1
 first=segment[position:position+1]
 if first==b"0":
  match=HEXADECIMAL.match(segment,position)
  base=16 if match else 8
  if match is None:match=OCTAL.match(segment,position)
 else:
  base=10;match=DECIMAL.match(segment,position)
 if match is None:return 0,position,False
 exact=int(match.group(),base)
 magnitude=min(exact,MASK64)
 unsigned=(-magnitude)&MASK64 if negative else magnitude
 return s32(unsigned),match.end(),True
def option(segment,position):
 value,end,found=number(segment,position)
 if not found:return value,end,0
 following=segment[end:end+1]
 if following==b",":return value,end+1,2
 if following==b"-":return value,end,3
 return value,end,1
def directional_difference(lower,upper):
 exact=upper-lower
 if exact<INT_MIN:return -1
 if exact>INT_MAX:return INT_MAX
 return exact
def model(export,captured,raw_nints,initial_output):
 require_arguments(export,captured,raw_nints,initial_output)
 if not admission(captured,raw_nints,initial_output):
  return dict(return_code=HIA_BAD_SHAPE,output_hex=initial_output.hex(),original_entries=0)
 n=s32(raw_nints);out=bytearray(initial_output)
 def write(slot,value):
  at=4*slot
  require(0<=slot and at+4<=len(out),"Independent model write outside output root")
  out[at:at+4]=(value&MASK32).to_bytes(4,"little")
 if n<0 or n==1:
  write(0,0)
  return dict(return_code=0,output_hex=out.hex(),original_entries=1)
 segment=captured[:captured.index(0)]
 validate=n==0;i=1;cursor=0
 while i<n or validate:
  if cursor==len(segment):break
  require(0<=cursor<len(segment),"Independent model cursor escaped first-NUL segment")
  slot=0 if validate else i
  value,cursor,status=option(segment,cursor)
  write(slot,value)
  if status==0:break
  if status==3:
   cursor+=1
   upper,unused_end,unused_found=number(segment,cursor)
   remaining=0 if validate else n-i
   # Materialize the mathematical half-open interval, independently of
   # the directional clamp used for the original returned int difference.
   amount=min(remaining,max(0,upper-value))
   if amount:
    interval=b"".join(((value+j)&MASK32).to_bytes(4,"little") for j in range(amount))
    at=slot*4
    require(at+len(interval)<=len(out),"Independent range would exceed owned output")
    out[at:at+len(interval)]=interval
   delta=directional_difference(value,upper)
   if delta<0:break
   if not validate and delta>remaining:
    i=n;break
   threshold=s32(INT_MAX-i)
   if delta>=threshold:break
   i=s32(i+s32(delta-1))
  i=s32(i+1)
  if status==1:break
 write(0,s32(i-1))
 return dict(return_code=cursor,output_hex=out.hex(),original_entries=1)
def case_inputs(case,control=False):
 fields={"id","family","export","captured_hex","raw_nints","initial_output_hex"}
 if control:fields|={"variant","wrong_return_code","wrong_output_hex"}
 require(type(case) is dict and set(case)==fields,"Unexpected case fields")
 require(type(case["id"]) is str and case["id"] and type(case["family"]) is str and case["family"],"Case labels required")
 roots=[]
 for field in ("captured_hex","initial_output_hex"):
  value=case[field];require(type(value) is str,"Hex root text required")
  raw=bytes.fromhex(value);require(raw.hex()==value,"Root must be complete canonical hex");roots.append(raw)
 require_arguments(case["export"],roots[0],case["raw_nints"],roots[1])
 if control:
  require(case["variant"] in VARIANTS,"Unknown wrong source variant")
  require(type(case["wrong_return_code"]) is int and 0<=case["wrong_return_code"]<=MASK64,"Wrong return must be u64")
  value=case["wrong_output_hex"]
  require(type(value) is str and bytes.fromhex(value).hex()==value,"Wrong output must be canonical hex")
 return roots
def expected(case):
 captured,out=case_inputs(case,control="variant" in case)
 return model(case["export"],captured,case["raw_nints"],out)
def original_entries(case):
 captured,out=case_inputs(case,control="variant" in case)
 return int(admission(captured,case["raw_nints"],out))
def extract_original_vectors():
 raw=ORIGINAL.read_bytes()
 require(len(raw)==9362 and hashlib.sha256(raw).hexdigest()==ORIGINAL_SHA,"Fixed KUnit source bytes changed")
 require(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==ORIGINAL_GIT,"Fixed KUnit Git identity changed")
 text=raw.decode("ascii")
 def array(marker):
  require(text.count(marker)==1,"Nonunique KUnit array marker")
  return text.split(marker,1)[1].split("};",1)[0]
 string_body=array("static const char *cmdline_test_range_strings[] = {")
 string_pattern=re.compile(r'"(?:\\.|[^"\\])*"')
 strings=[ast.literal_eval(m.group()) for m in string_pattern.finditer(string_body)]
 require(not re.sub(r"[\s,]","",string_pattern.sub("",string_body)),"Unparsed KUnit string-array bytes")
 values_body=array("static const int cmdline_test_range_values[][16] = {")
 row_pattern=re.compile(r"\{([^{}]*)\}")
 def ints(body):
  parts=[s.strip() for s in body.split(",") if s.strip()]
  require(all(re.fullmatch(r"[+-]?[0-9]+",s) for s in parts),"Unsupported KUnit int literal")
  return [int(s,10) for s in parts]
 values=[ints(m.group(1)) for m in row_pattern.finditer(values_body)]
 require(not re.sub(r"[\s,]","",row_pattern.sub("",values_body)),"Unparsed KUnit value-array bytes")
 require(len(strings)==len(values)==20 and all(len(row)<=16 for row in values),"KUnit normal vector shape")
 normal=[dict(index=i,input_hex=s.encode("ascii").hex(),nints=16,expected_words=row+[0]*(16-len(row)),
              count_only_expected=row[0]) for i,(s,row) in enumerate(zip(strings,values,strict=True))]
 overflow_body=array("} cmdline_test_range_overflow_cases[] = {")
 overflow_pattern=re.compile(r'\{\s*("(?:\\.|[^"\\])*")\s*,\s*\{([^{}]*)\}\s*,\s*([+-]?[0-9]+)\s*,?\s*\}')
 overflow=[]
 for i,m in enumerate(overflow_pattern.finditer(overflow_body)):
  s=ast.literal_eval(m.group(1));row=ints(m.group(2))
  require(len(row)<=4,"KUnit overflow row exceeds4")
  overflow.append(dict(index=i,input_hex=s.encode("ascii").hex(),nints=4,
   expected_words=row+[0]*(4-len(row))+[0,0],count_only_expected=int(m.group(3))))
 require(len(overflow)==7 and not re.sub(r"[\s,]","",overflow_pattern.sub("",overflow_body)),"Unparsed KUnit overflow bytes")
 return dict(schema="heptakernel.cmdline-options-original-test-vectors.v1",
  source=dict(repository="gregkh/linux",commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    upstream_path="lib/tests/cmdline_kunit.c",bytes=len(raw),sha256=ORIGINAL_SHA,git_blob=ORIGINAL_GIT),
  extraction="Static literal extraction of complete20 normal and7 overflow rows; omitted C array initializers become zero.",
  original_KUnit_executed=False,original_random_generator_executed=False,normal=normal,overflow=overflow)
def original_vectors():
 value=json.loads(VECTORS.read_text("utf-8"))
 require(value==extract_original_vectors(),"Extracted KUnit vectors differ from complete original arrays")
 return value
def words(raw):return [s32(int.from_bytes(raw[i:i+4],"little")) for i in range(0,len(raw)-3,4)]
def poison(size,seed=0):return bytes(((i*73+seed*29+165)&255) for i in range(size))
def make_case(label,family,captured,raw_nints,out):
 return dict(id=label,family=family,export=EXPORT,captured_hex=captured.hex(),raw_nints=raw_nints&MASK64,initial_output_hex=out.hex())
def controls():
 a=b"\xa5"*16;b=b"\x5a"*16;c=poison(9,7)
 wrong_a=(0).to_bytes(4,"little")+((-5)&MASK32).to_bytes(4,"little")+a[8:]
 wrong_b=(0).to_bytes(4,"little")+b[4:]
 wrong_c=(1<<31).to_bytes(4,"little")+c[4:]
 return [
  dict(**make_case("wrong-range-diff-wrap","wrong-range-diff-wrap",b"-5-2147483647\0",4,a),
       variant="range-diff-wrap",wrong_return_code=3,wrong_output_hex=wrong_a.hex()),
  dict(**make_case("wrong-drop-attempt-write","wrong-drop-attempt-write",b"5-a\0",4,b),
       variant="drop-attempt-write",wrong_return_code=2,wrong_output_hex=wrong_b.hex()),
  dict(**make_case("wrong-unsigned-count-guard","wrong-unsigned-count-guard",b"1-2147483646,0,0-0\0",0,c),
       variant="unsigned-count-guard",wrong_return_code=18,wrong_output_hex=wrong_c.hex())]
def cases():
 rows=[];seen=set()
 def add(family,captured,n,out):
  require(type(captured) is bytes and type(out) is bytes,"Catalog roots must be bytes")
  raw=n&MASK64;key=(captured,raw,out)
  if key in seen:return
  seen.add(key);rows.append(make_case(f"{family}-{len(rows):05d}",family,captured,raw,out))
 vectors=original_vectors()
 for group in ("normal","overflow"):
  for row in vectors[group]:
   s=bytes.fromhex(row["input_hex"])+b"\0"
   add("original-"+group+"-materialized",s,row["nints"],bytes(4*len(row["expected_words"])))
   add("original-"+group+"-count-only",s,0,bytes(64 if group=="normal" else 4))
   for n in (-1,0,1,2,3,4,8,16):
    size=max(4,4*max(n,1))+((row["index"]+n)%4)
    add("original-poisoned-capacity",s,n,poison(size,row["index"]+n))
 literals=[
  b"",b"-",b"a",b"0",b"1,",b"1,,2",b"4,-",b"-5-",b"-5-a",b"0-a",b"0-",b"-1--",
  b"1-100",b"1,5-100,7",b"1-2147483646",b"1-2147483646,0",b"1-2147483646,0,0",
  b"1-2147483646,0,0-0",b"1-2147483646,0,0-1,9",b"0-2147483647",b"-5-2147483647",
  b"2147483647--5",b"1,0-2147483647",b"0-2147483648",b"2147483648-0",b"0-4294967296",
  b"18446744073709551616",b"-18446744073709551616",b"0x",b"0x0",b"0Xf",b"08",b"-1-08",b"0--0"]
 for j,s in enumerate(literals):
  for n in (INT_MIN,-1,0,1,2,4,16):
   size=max(4,4*max(1,n))+j%4
   add("semantic-boundary",s+b"\0",n,poison(size,j))
   if n in (0,2,4):
    for high in (1,0x80000000,0xffffffff):
     add("raw-nints-low32-projection",s+b"\0\xffignored",((high<<32)|(n&MASK32)),poison(size,j))
 alphabet=b"0-1,8x+a "
 for length in range(4):
  for j,tuple_bytes in enumerate(itertools.product(alphabet,repeat=length)):
   s=bytes(tuple_bytes);n=(0,1,2,4,7,-1)[j%6]
   add("short-byte-grammar",s+b"\0",n,poison(4*max(1,n)+j%4,j%19))
 for x in range(256):
  for j,s in enumerate((bytes([x]),b"-"+bytes([x]),b"1"+bytes([x])+b"2",b"0-"+bytes([x])+b"7")):
   n=(0,2,4,8)[j]
   add("all-byte-positions",s+b"\0\x99suffix",n,poison(4*n+1 if n else 5,x+j))
 numbers=[0,1,7,8,9,10,15,16,255,256,INT_MAX-1,INT_MAX,1<<31,(1<<31)+1,
          MASK32,MASK32+1,(1<<63)-1,1<<63,MASK64-1,MASK64,MASK64+1,10**40]
 for j,value in enumerate(numbers):
  forms=[str(value).encode(),("-"+str(value)).encode(),("0x"+format(value,"x")).encode(),
         ("-0X"+format(value,"X")).encode(),("0"+format(value,"o")).encode()]
  for k,s in enumerate(forms):
   for q,tail in enumerate((b"",b",",b",0",b"-0",b"--1",b"z",b"+1",b" 1")):
    n=(0,2,4,8)[(j+k+q)%4]
    add("radix-saturation-delimiter",s+tail+b"\0",n,poison(max(4,4*n)+q%4,j+k))
 endpoints=[INT_MIN,INT_MIN+1,-5,-1,0,1,5,INT_MAX-1,INT_MAX,1<<31,MASK32,MASK32+1,MASK64,MASK64+1]
 for j,left in enumerate(endpoints):
  for k,right in enumerate(endpoints):
   s=(str(left)+"-"+str(right)).encode()+b"\0"
   for n in (0,2,3,4,8):
    add("range-direction-clamp",s,n,poison(max(4,4*n)+(j+k)%4,j*17+k))
 for n in (INT_MIN,-1,0,1,2,1024,1025,INT_MAX):
  for j,size in enumerate((0,1,3,4,5,7,8,15,16,17,4095,4096,4097)):
   for captured in (b"",b"\0",b"1",b"1\0",b"\xff\xfe"):
    add("shape-and-quick",captured,n,poison(size,j))
 for size in (4095,4096,4097):
  for n in (-1,0,1,2):
   for suffix in (b"",b"\0"):
    captured=b"1"*(size-len(suffix))+suffix
    add("capture-maximum",captured,n,poison(8 if n==2 else 5,size))
 for length in (1,19,20,63,255,1023,4094,4095):
  for digit in (b"0",b"9"):
   add("long-number",digit*length+b"\0",0,poison(7,length))
   if length<=4094:add("long-upper-lookahead",b"0-"+digit*(length-1)+b"\0",4,poison(17,length))
 for repeats in (1,7,127,1023,2047):
  s=b"0-"*repeats+b"0"
  add("dense-equal-ranges",s+b"\0",0,poison(7,repeats))
  add("dense-equal-ranges",s+b"\0",1024,poison(4096,repeats))
  t=b"1,"*repeats+b"1"
  add("dense-count-attempts",t+b"\0",0,poison(9,repeats))
 for repeats in (1,127,1023,2042):
  s=b"0-"*repeats+b"2147483647"
  require(len(s)+1<=4096,"Dense fill exceeds declared capture")
  add("dense-equal-then-full-range",s+b"\0",1024,poison(4096,repeats))
 # First-NUL suffix bytes are retained, not appended to the parser segment.
 for j,s in enumerate((b"",b"1-3",b"5-a",b"-",b"1-2147483646,0,0")):
  for suffix in (b"",b"9-99",bytes(range(256)),b"\0\xff\x00"):
   for n in (0,1,4,-1):add("ignored-input-suffix",s+b"\0"+suffix,n,poison(19,j))
 return rows
def literal_checks():
 checks=[
  (b"",0,0,0,[]),(b"-",4,1,0,[0]),(b"a",4,0,0,[0]),
  (b"7--9",16,2,0,[7]),(b"5-a",16,2,0,[5]),(b"-5-",16,3,5,[-5,-4,-3,-2,-1]),
  (b"-5-a",16,3,5,[-5,-4,-3,-2,-1,0]),(b"1-100",4,2,3,[1,2,3]),
  (b"1,5-100,7",4,4,3,[1,5,6]),(b"1-2147483646",0,12,2147483646,[]),
  (b"1-2147483646,0",0,14,2147483647,[]),(b"1-2147483646,0,0",0,16,INT_MIN,[]),
  (b"1-2147483646,0,0-0",0,17,INT_MAX,[]),
  (b"1-2147483646,0,0-1,9",0,17,INT_MAX,[]),
  (b"0-2147483647",0,2,0,[]),(b"-5-2147483647",0,3,0,[]),
  (b"2147483647--5",4,11,0,[INT_MAX]),(b"1,0-2147483647",0,4,1,[]),
  (b"0-2147483648",4,2,0,[0]),
  (b"18446744073709551616",4,20,1,[-1]),
  (b"-18446744073709551616",4,21,1,[1]),
  (b"1,,2",4,2,1,[1,0]),(b"1,",4,2,1,[1]),(b"4,-",4,3,1,[4,0]),
  (b"0x",4,1,1,[0]),(b"0Xf",4,3,1,[15]),(b"08",4,1,1,[0]),
  (b"-1-2",16,4,4,[-1,0,1,2]),(b"0--0",4,4,1,[0])]
 for raw,n,cursor,count,values in checks:
  initial=poison(max(4,4*max(n,1))+3,19)
  got=model(EXPORT,raw+b"\0",n&MASK64,initial)
  wanted=bytearray(initial);wanted[:4]=(count&MASK32).to_bytes(4,"little")
  for i,v in enumerate(values,1):wanted[4*i:4*i+4]=(v&MASK32).to_bytes(4,"little")
  require((got["return_code"],got["output_hex"],got["original_entries"])==(cursor,wanted.hex(),1),
          "Independent literal mismatch: "+repr((raw,n,got,cursor,count,values)))
 return len(checks)
def independent_properties():
 checks=0
 for lower in range(-8,9):
  for upper in range(lower,9):
   segment=(str(lower)+"-"+str(upper)).encode();upper_start=len(str(lower))+1;delta=upper-lower
   for n in range(0,10):
    initial=poison(4*max(n,1)+3,lower-upper)
    got=model(EXPORT,segment+b"\0",n,initial);wanted=bytearray(initial)
    if n==0:count=delta+1;cursor=len(segment);values=[]
    elif n==1:count=0;cursor=0;values=[]
    else:
     count=min(n-1,delta+1);cursor=upper_start if n-1<=delta else len(segment)
     values=list(range(lower,lower+count))
    wanted[:4]=(count&MASK32).to_bytes(4,"little")
    for i,v in enumerate(values,1):wanted[4*i:4*i+4]=(v&MASK32).to_bytes(4,"little")
    require((got["return_code"],got["output_hex"])==(cursor,wanted.hex()),"Closed interval/capacity property")
    checks+=1
 projections=0
 for n in (INT_MIN,-1,0,1,2,3,4,1024,1025,INT_MAX):
  for raw in (b"",b"a",b"1-7",b"-5-a",b"1-2147483646,0,0"):
   captured=raw+b"\0";out=poison(19,7);base=n&MASK32
   expected0=model(EXPORT,captured,base,out)
   for high in (0,1,0x7fffffff,0x80000000,0xffffffff):
    require(model(EXPORT,captured,(high<<32)|base,out)==expected0,"Full raw_nints projection")
    projections+=1
 return dict(closed_interval_capacity_cases=checks,low32_projection_cases=projections)
def selfcheck():
 vectors=original_vectors();original_count=0
 for group in ("normal","overflow"):
  for row in vectors[group]:
   captured=bytes.fromhex(row["input_hex"])+b"\0"
   initial=bytes(4*len(row["expected_words"]))
   got=model(EXPORT,captured,row["nints"],initial)
   require(words(bytes.fromhex(got["output_hex"]))==row["expected_words"],"Original KUnit materialized row mismatch")
   count_initial=poison(19,row["index"])
   counted=model(EXPORT,captured,0,count_initial);raw=bytes.fromhex(counted["output_hex"])
   require(words(raw)[0]==row["count_only_expected"] and raw[4:]==count_initial[4:],"Original KUnit count-only row mismatch")
   original_count+=1
 literal_count=literal_checks();properties=independent_properties();rows=cases()
 require(len({r["id"] for r in rows})==len(rows),"Duplicate catalog ID")
 families={};admitted=quick=refused=negative_counts=0
 for row in rows:
  cap,out=case_inputs(row);got=expected(row)
  require(got["original_entries"]==original_entries(row),"Independent admission API mismatch")
  require(len(bytes.fromhex(got["output_hex"]))==len(out),"Model changed output root length")
  if got["original_entries"]:
   admitted+=1;n=s32(row["raw_nints"])
   quick+=int(n<0 or n==1)
   negative_counts+=int(words(bytes.fromhex(got["output_hex"]))[0]<0)
  else:
   refused+=1;require(got["return_code"]==HIA_BAD_SHAPE and got["output_hex"]==out.hex(),"Adapter refusal changed output")
  families[row["family"]]=families.get(row["family"],0)+1
 for row in controls():
  case_inputs(row,True);got=expected(row)
  require((got["return_code"],got["output_hex"])!=(row["wrong_return_code"],row["wrong_output_hex"]),"Wrong witness does not distinguish")
 return dict(schema="heptakernel.cmdline-options-independent-model-check.v1",status="PASS_SOURCE_ONLY",
  case_source=identity(__file__),original_source=identity(ORIGINAL),vectors=identity(VECTORS),
  original_literal_rows=original_count,original_kernel_tests_executed=False,
  literal_checks=literal_count,independent_properties=properties,
  cases=len(rows),families=families,admitted_model_cases=admitted,quick_model_cases=quick,
  refused_model_cases=refused,negative_final_count_model_cases=negative_counts,
  controls=controls(),oracle="Regex-selected number segments, exact Python integer saturation, exact interval materialization and explicit signed32 projections.",
  HIA_interpretation=False,compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0)
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--write-vectors",action="store_true")
 parser.add_argument("--report",type=Path,required=True);args=parser.parse_args()
 if args.write_vectors:
  VECTORS.parent.mkdir(parents=True,exist_ok=True)
  with VECTORS.open("xb") as f:f.write(canonical(extract_original_vectors()))
 report=selfcheck()
 with args.report.open("xb") as f:f.write(canonical(report))
 print(json.dumps({k:report[k] for k in ("status","original_literal_rows","literal_checks","independent_properties","cases","admitted_model_cases","quick_model_cases","refused_model_cases","negative_final_count_model_cases")},sort_keys=True))
if __name__=="__main__":main()
