#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent segment/stdlib oracle for the versioned Linux Base64 adapter."""
from __future__ import annotations
import base64,hashlib,json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
M=(1<<64)-1
BAD=(-256)&M
ERROR=M
MAX_SOURCE=(1<<31)-1
MAX_DESTINATION=(1<<63)-1
ENCODE="native_linux_base64_encode_v1"
DECODE="native_linux_base64_decode_v1"
EXPORTS=(ENCODE,DECODE)
ALPHABETS=(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
           b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
           b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,")
VECTORS=ROOT/"tests/fixtures/linux_base64_v1/original-base64-test-vectors.json"
VECTOR_SHA256="fdac5a673b081a50be22653f52747491db8e9be0f21d7857681c981435fd8321"

def require(condition,message):
 if not condition:raise ValueError(message)

def strict_object(pairs):
 result={}
 for key,value in pairs:
  require(key not in result,"Duplicate JSON key")
  result[key]=value
 return result

def vector_data():
 raw=VECTORS.read_bytes()
 require(hashlib.sha256(raw).hexdigest()==VECTOR_SHA256,"Original literal fixture changed")
 value=json.loads(raw,object_pairs_hook=strict_object)
 require(value["schema"]=="heptakernel.linux-base64-original-literals.v1" and value["literal_case_count"]==60 and len(value["vectors"])==60,"Original literal count differs")
 return value

def required_capacity(export,length,padding):
 require(export in EXPORTS and type(length) is int and length>=0 and padding in (0,1),"Invalid mathematical capacity input")
 if export==ENCODE:
  return 4*((length+2)//3) if padding else (4*length+2)//3
 return 3*(length//4) if padding else (3*length)//4

def _encode(source,padding,variant):
 standard=base64.b64encode(source)
 encoded=standard.translate(bytes.maketrans(b"+/",ALPHABETS[variant][-2:]))
 return encoded if padding else encoded.rstrip(b"=")

def _decode_segments(source,padding,variant):
 """Decode the maximal valid complete-quartet prefix, then a canonical tail."""
 alphabet=ALPHABETS[variant]
 character_class=b"["+re.escape(alphabet)+b"]"
 prefix_pattern=re.compile(b"(?:"+character_class+b"{4})*")
 stop=prefix_pattern.match(source).end()
 prefix=source[:stop]
 standard=prefix.translate(bytes.maketrans(alphabet[-2:],b"+/"))
 completed=base64.b64decode(standard,validate=True)
 tail=source[stop:]
 if not tail:return len(completed),completed
 if padding:
  legal=bool(re.fullmatch(character_class+b"{2}==|"+character_class+b"{3}=",tail))
 else:
  legal=len(tail) in (2,3) and bool(re.fullmatch(character_class+b"+",tail))
 if not legal:return ERROR,completed
 padded=tail if padding else tail+b"="*((-len(tail))%4)
 standard_tail=padded.translate(bytes.maketrans(alphabet[-2:],b"+/"))
 decoded_tail=base64.b64decode(standard_tail,validate=True)
 if _encode(decoded_tail,padding,variant)!=tail:
  return ERROR,completed
 written=completed+decoded_tail
 return len(written),written

def model(export,source,destination,padding,variant,declared_lengths=None):
 require(export in EXPORTS and type(source) is bytes and type(destination) is bytes,"Invalid model roots/export")
 require(type(padding) is int and 0<=padding<=M and type(variant) is int and 0<=variant<=M,"Scalars must be full u64 words")
 lengths={"source":len(source),"destination":len(destination)}
 if declared_lengths is not None:
  require(type(declared_lengths) is dict and set(declared_lengths)<=set(lengths),"Unknown declared view")
  require(all(type(v) is int and 0<=v<=M for v in declared_lengths.values()),"Declared extents must be full u64")
  lengths.update(declared_lengths)
 unchanged={"source":source.hex(),"destination":destination.hex()}
 def refusal():
  return {"return_code":BAD,"roots_after":unchanged,"original_entries":0,"bytes_written":0}
 n,capacity=lengths["source"],lengths["destination"]
 if n>MAX_SOURCE or capacity>MAX_DESTINATION or padding not in (0,1) or variant not in (0,1,2):
  return refusal()
 required=required_capacity(export,n,padding)
 if (export==ENCODE and required>MAX_SOURCE) or capacity<required:return refusal()
 require(lengths=={"source":len(source),"destination":len(destination)},
         "Metadata-admitted fixture must own its entire declared views; no short allocation for a huge valid extent")
 if export==ENCODE:
  written=_encode(source,padding,variant);status=len(written)
 else:status,written=_decode_segments(source,padding,variant)
 require(len(written)<=required<=capacity,"Independent output capacity bound differs")
 output=written+destination[len(written):]
 return {"return_code":status,"roots_after":{"source":source.hex(),"destination":output.hex()},
         "original_entries":1,"bytes_written":len(written)}

def expected(case):
 result=model(case["export"],bytes.fromhex(case["roots"]["source"]),bytes.fromhex(case["roots"]["destination"]),
              case["scalars"]["padding"],case["scalars"]["variant"],case.get("declared_lengths"))
 return {key:result[key] for key in ("return_code","roots_after")}

def original_entries(case):
 return model(case["export"],bytes.fromhex(case["roots"]["source"]),bytes.fromhex(case["roots"]["destination"]),
              case["scalars"]["padding"],case["scalars"]["variant"],case.get("declared_lengths"))["original_entries"]

def written_length(case):
 return model(case["export"],bytes.fromhex(case["roots"]["source"]),bytes.fromhex(case["roots"]["destination"]),
              case["scalars"]["padding"],case["scalars"]["variant"],case.get("declared_lengths"))["bytes_written"]

def make_case(identifier,family,export,source,padding,variant,capacity=None,seed=165):
 if capacity is None:capacity=required_capacity(export,len(source),padding)+5
 destination=bytes((seed+29*i)&255 for i in range(capacity))
 return {"id":identifier,"family":family,"export":export,
         "roots":{"source":source.hex(),"destination":destination.hex()},
         "scalars":{"padding":padding,"variant":variant}}

def ordinary_cases():
 rows=[]
 def add(family,export,source,padding,variant,capacity=None,seed=165):
  row=make_case("ordinary-"+str(len(rows)).zfill(5),family,export,source,padding,variant,capacity,seed)
  rows.append(row);return row
 literals=vector_data()
 for vector in literals["vectors"]:
  row=add("original-KUnit-literal",ENCODE if vector["operation"]=="encode" else DECODE,
          bytes.fromhex(vector["source_hex"]),vector["padding"],vector["variant"])
  row["original_vector_id"]=vector["id"]
 sample=bytes.fromhex(literals["relational_variant_sample"]["source_hex"])
 for variant in (0,1,0,2):add("original-variant-sample-derived-encode",ENCODE,sample,0,variant)
 for variant in (1,2):add("original-variant-sample-derived-decode",DECODE,_encode(sample,0,variant),0,variant)
 for variant in range(3):
  for padding in (0,1):
   for value in range(256):
    add("all-byte-one-byte-input",ENCODE,bytes([value]),padding,variant)
    add("all-byte-two-byte-tail",ENCODE,bytes([37,value]),padding,variant)
   for n in range(25):
    source=bytes((i*71+n*11)&255 for i in range(n))
    add("group-and-tail-boundary",ENCODE,source,padding,variant)
    add("canonical-roundtrip-input",DECODE,_encode(source,padding,variant),padding,variant)
   for n in (257,4097,8193):
    source=bytes((i*17+(i>>8)*13+3)&255 for i in range(n))
    add("allocated-long-sample",ENCODE,source,padding,variant)
    add("allocated-long-canonical",DECODE,_encode(source,padding,variant),padding,variant)
   for n in range(1,21):
    source=b"A"*n;needed=required_capacity(DECODE,n,padding)
    if needed:add("decode-capacity-one-short",DECODE,source,padding,variant,needed-1)
    raw=bytes(range(n));needed=required_capacity(ENCODE,n,padding)
    add("encode-capacity-one-short",ENCODE,raw,padding,variant,needed-1)
   add("zero-extent-no-access",ENCODE,b"",padding,variant,0)
   add("zero-extent-no-access",DECODE,b"",padding,variant,0)
   add("padded-short-no-read",DECODE,b"Z",padding,variant,0)
   add("empty-output-tail-policy",DECODE,b"Zg",padding,variant,0)
  for position in range(4):
   for value in range(256):
    source=bytearray(b"AAAA");source[position]=value
    add("complete-reverse-byte-domain",DECODE,bytes(source),1,variant)
  for value in range(256):
   add("unpadded-final-byte-domain",DECODE,b"AAA"+bytes([value]),0,variant)
  for padding in (0,1):
   for value in range(64):
    pair=b"A"+bytes([ALPHABETS[variant][value]])
    triple=b"AA"+bytes([ALPHABETS[variant][value]])
    add("two-symbol-pad-bit-domain",DECODE,pair+(b"==" if padding else b""),padding,variant)
    add("three-symbol-pad-bit-domain",DECODE,triple+(b"=" if padding else b""),padding,variant)
   tails=(b"",b"A",b"AA",b"AAA",b"AAAA",b"=",b"==",b"===",b"====",b"A===",b"AA==",b"AAA=",
          b"Zh",b"Zm9",b"Zh==",b"Zm9=",b"Zg=!",b"Zm$=",b"AA=A",b"AA==A",
          b"\0",b"Zg\0=",b"AA\nA",b"AA A",b"\xffAAA",b"+/AA",b"-_AA",b"+,AA")
   for groups in (0,1,2,16):
    prefix=b"Zm9v"*groups
    for tail in tails:add("late-error-prefix-and-tail",DECODE,prefix+tail,padding,variant)
 return rows

def invalid_shape_cases():
 rows=[]
 def add(label,export,padding=0,variant=0,source_length=0,destination_length=0):
  row=make_case("metadata-"+str(len(rows)).zfill(3),label,export,b"",padding,variant,0)
  row["declared_lengths"]={"source":source_length,"destination":destination_length}
  row["expect_no_access"]=True
  require(expected(row)["return_code"]==BAD,"Metadata-only probe unexpectedly admitted")
  rows.append(row)
 for export in EXPORTS:
  for length in (1<<31,(1<<32)-1,1<<63,M):add("source-outside-int-domain",export,source_length=length)
  for length in (1<<63,M):add("destination-outside-int64-domain",export,destination_length=length)
  for flag in (2,255,1<<32,(1<<32)+1,M):add("full-padding-word-refusal",export,padding=flag)
  for variant in (3,255,1<<32,(1<<32)+1,M):add("full-variant-word-refusal",export,variant=variant)
 add("first-padded-unrepresentable-return",ENCODE,padding=1,source_length=1610612734,destination_length=MAX_DESTINATION)
 add("first-unpadded-unrepresentable-return",ENCODE,padding=0,source_length=1610612736,destination_length=MAX_DESTINATION)
 add("maximum-source-unrepresentable-padded-return",ENCODE,padding=1,source_length=MAX_SOURCE,destination_length=MAX_DESTINATION)
 add("maximum-source-unrepresentable-unpadded-return",ENCODE,padding=0,source_length=MAX_SOURCE,destination_length=MAX_DESTINATION)
 for export in EXPORTS:
  for padding in (0,1):
   add("large-content-independent-capacity-refusal",export,padding=padding,source_length=1<<20,destination_length=0)
 return rows

def cases():
 return ordinary_cases()+invalid_shape_cases()

def controls():
 first=make_case("wrong-urlsafe-slash","wrong-witness",ENCODE,b"\xff",0,1,5)
 first.update(variant="urlsafe-slash",wrong_return_code=2,
              wrong_roots_after={"source":"ff","destination":(b"/w"+bytes.fromhex(first["roots"]["destination"])[2:]).hex()})
 second=make_case("wrong-ignore-tail-pad-bits","wrong-witness",DECODE,b"Zh",0,0,4)
 second.update(variant="ignore-tail-pad-bits",wrong_return_code=1,
               wrong_roots_after={"source":"5a68","destination":(b"f"+bytes.fromhex(second["roots"]["destination"])[1:]).hex()})
 third=make_case("wrong-drop-complete-quartet-writes","wrong-witness",DECODE,b"Zm9v====",1,0,9)
 third.update(variant="drop-complete-quartet-writes",wrong_return_code=ERROR,wrong_roots_after=dict(third["roots"]))
 return [first,second,third]

def literal_checks():
 fixture=vector_data()
 original=(ROOT/"tests/linux_reference/base64_v1_locked/lib/tests/base64_kunit.c").read_bytes()
 require(hashlib.sha256(original).hexdigest()==fixture["upstream_sha256"],"Original KUnit bytes differ")
 rows=[]
 for vector in fixture["vectors"]:
  call=vector["original_call"].encode("ascii");start=vector["byte_offset"]
  require(original[start:start+len(call)]==call,"Original literal call bytes differ")
  require(original[:start].count(b"\n")+1==vector["line"],"Original literal line differs")
  row=make_case(vector["id"],"original-literal-check",ENCODE if vector["operation"]=="encode" else DECODE,
                bytes.fromhex(vector["source_hex"]),vector["padding"],vector["variant"])
  got=expected(row);want=vector["expected_return"]&M
  require(got["return_code"]==want,"Original literal return differs")
  if vector["expected_written_hex"] is not None:
   written=bytes.fromhex(vector["expected_written_hex"])
   require(bytes.fromhex(got["roots_after"]["destination"])[:len(written)]==written,"Original literal expected bytes differ")
  rows.append({"id":vector["id"],"return_code":want,"original_C_executed":False})
 for row in controls():
  require(expected(row)!={"return_code":row["wrong_return_code"],"roots_after":row["wrong_roots_after"]},"Wrong witness does not distinguish")
 return {"original_literal_checks":rows,"original_literal_count":len(rows),"relational_variant_calls_extracted":6,
         "original_KUnit_executed":False,"RNG_or_benchmark_executed":False}

def independent_properties():
 checked=0
 for n in sorted({0,1,2,3,4,1610612733,1610612734,1610612735,1610612736,MAX_SOURCE}|
                 {x for power in range(31) for x in ((1<<power)-1,1<<power,(1<<power)+1) if 0<=x<=MAX_SOURCE}):
  product=n*2863311531
  require(product<(1<<63) and (product>>33)==n//3,"Closed-form division-by-three identity differs")
  for padding in (0,1):
   q,r=divmod(n,3)
   require(required_capacity(ENCODE,n,padding)==4*q+(0 if r==0 else 4 if padding else r+1),"Independent encoding capacity differs")
   q,r=divmod(n,4)
   require(required_capacity(DECODE,n,padding)==3*q+(r-1 if not padding and r>=2 else 0),"Independent decoding capacity differs")
   checked+=2
 for padding,bound in ((1,1610612733),(0,1610612735)):
  require(required_capacity(ENCODE,bound,padding)<=MAX_SOURCE and required_capacity(ENCODE,bound+1,padding)>MAX_SOURCE,"Exact encoding return-domain boundary differs")
 original=(ROOT/"tests/linux_reference/base64_v1_locked/lib/base64.c").read_bytes()
 arrays=re.findall(rb'\[BASE64_(?:STD|URLSAFE|IMAP)\] = "([^"]+)"',original)
 require(tuple(arrays)==ALPHABETS and all(len(x)==64 and len(set(x))==64 for x in arrays),"Original alphabet literal identities differ")
 return {"mathematical_capacity_checks":checked,"complete_original_alphabets":3,
         "huge_admitted_views_allocated_or_executed":False,"oracle":"stdlib Base64, maximal complete-quartet regex prefix, independent canonical re-encoding of tail"}

if __name__=="__main__":
 values=cases();identifiers=[row["id"] for row in values]
 require(len(set(identifiers))==len(identifiers),"Duplicate case IDs")
 report={"status":"PASS_MODEL_ONLY","ordinary_cases":len(ordinary_cases()),"invalid_metadata_cases":len(invalid_shape_cases()),
         "controls":len(controls()),"literals":literal_checks(),"properties":independent_properties(),
         "native_calls":0,"original_C_calls":0,"source_interpreter_calls":0}
 print(json.dumps(report,sort_keys=True))
