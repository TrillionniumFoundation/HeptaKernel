#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the ordinary bounded UUID/GUID parser; no compilation or native execution."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_uuid_guid_v1.hepta"
ABI=ROOT/"compatibility/native-linux-uuid-guid-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-uuid-guid-v1-linux-source-lock.json"
LOCKED="tests/linux_reference/uuid_guid_v1_locked"
PARENT=ROOT/"tests/fixtures/linux_uuid_guid_v1/linux-hex-parent.hepta.txt"
PARENT_COMMIT="dde81f22bb9c10720e69dcb4d22ce198226e72f2"
PARENT_GIT="81e0ab57ccd868d6f878935ae658b6ac86367fee"
PARENT_SHA="f95c55c647ed08bfd3951e4acf60807172fa6f35e6203e352c07a1b47ea88c62"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT="e9b680f0c96466f6cf9bde09fb5b20ea61105da3"
EXPORTS=("native_linux_uuid_is_valid_v1","native_linux_uuid_parse_v1","native_linux_guid_parse_v1")
EXPORT=EXPORTS[0]
CONVERTER="uuid_guid_v1_parse"
HEX="uuid_guid_v1_hex"
VARIANTS=("correct","drop-hyphen-validation","guid-no-swap","write-before-validation")
MASK64=(1<<64)-1
INT64_MAX=(1<<63)-1
EINVAL=(-22)&MASK64
HIA_BAD_SHAPE=(-256)&MASK64
BAD_SHAPE=HIA_BAD_SHAPE
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
SOURCE_INDEX=(0,2,4,6,9,11,14,16,19,21,24,26,28,30,32,34)
GUID_INDEX=(3,2,1,0,5,4,7,6,8,9,10,11,12,13,14,15)
PINS=[
  [
    "lib/uuid.c",
    3013,
    "128a51f1879b6c5d7c1a3e86360a8c3091fc5dce",
    "bcb3dce5754b705a10fafcb50c9d40ccc54e280e487beddeaa74a4aa1784d357"
  ],
  [
    "include/linux/uuid.h",
    2548,
    "43d4a79b273d17ee7d4d5990ff358c4d53fa08ab",
    "a7c5418fa73f15fc23a1c04a1580fbe48559a9394254c8b396ec2df6924e029e"
  ],
  [
    "lib/tests/uuid_kunit.c",
    4359,
    "2ef64fbe67d6f9de5762ac8d625332957cc9f1ee",
    "cd25ba01e64e02690b1a1ec2777b7704b96ab65d3995ef3725160c94e64691c1"
  ],
  [
    "include/linux/hex.h",
    884,
    "2618382e5b0c2d14e3222799375d0faf9301a806",
    "b367b30dcb8c0e971110bc73ee1c06801d1059336646e626ce84d66f1f8f6774"
  ],
  [
    "lib/hexdump.c",
    8700,
    "2e5cd8c24769d79d5efb86b43857f458697de127",
    "8dc7763f4e57463bdd71dbc6c07dabc75c01ac42413c1ae09073794e859c7f2b"
  ],
  [
    "include/linux/ctype.h",
    1912,
    "bc95aef2219cf43437acca25f190bdf50ee54c4c",
    "eb8af725f1e42866009e36ed110bc03d0b6e3eb522b475573e7226530f803d50"
  ],
  [
    "lib/ctype.c",
    1426,
    "c819fe269eb2b6b60f9b70acf966307b50d45dc0",
    "1675d7654e76e66979b031d05570f73438f1f3808fca8c6f1d51274181ad2d59"
  ],
  [
    "fs/efivarfs/inode.c",
    4506,
    "f0d009555fc6600cc305bfa44163050915a900fd",
    "91820453bea6da34cef53b6c6e89cdc62902149cbdab388c5bc1f7be785c85b3"
  ]
]
CORRECT="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_uuid_is_valid_v1,native_linux_uuid_parse_v1,native_linux_guid_parse_v1)\nfn native_linux_uuid_is_valid_v1(captured:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(captured:readbuf)\n  length:usize = buffer.len(captured)\n  minimum:usize = const() {\"value\":36}\n  maximum:usize = const() {\"value\":9223372036854775807}\n  short:bool = compare.lt(length,minimum)\n  long:bool = compare.gt(length,maximum)\n  bad:bool = bool.or(short,long)\n  branch bad invalid() initialize(captured)\nblock initialize(i_captured:readbuf)\n  zero:usize = const() {\"value\":0}\n  jump check(i_captured,zero)\nblock check(c_captured:readbuf,c_index:usize)\n  limit:usize = const() {\"value\":36}\n  inside:bool = compare.lt(c_index,limit)\n  branch inside load(c_captured,c_index) valid()\nblock load(l_captured:readbuf,l_index:usize)\n  character:u8 = buffer.load(l_captured,l_index)\n  eight:usize = const() {\"value\":8}\n  thirteen:usize = const() {\"value\":13}\n  eighteen:usize = const() {\"value\":18}\n  twenty_three:usize = const() {\"value\":23}\n  is_eight:bool = compare.eq(l_index,eight)\n  is_thirteen:bool = compare.eq(l_index,thirteen)\n  is_eighteen:bool = compare.eq(l_index,eighteen)\n  is_twenty_three:bool = compare.eq(l_index,twenty_three)\n  early:bool = bool.or(is_eight,is_thirteen)\n  late:bool = bool.or(is_eighteen,is_twenty_three)\n  hyphen:bool = bool.or(early,late)\n  branch hyphen dash(l_captured,l_index,character) hexadecimal(l_captured,l_index,character)\nblock dash(h_captured:readbuf,h_index:usize,h_character:u8)\n  h_dash:u8 = const() {\"value\":45}\n  h_match:bool = compare.eq(h_character,h_dash)\n  branch h_match next(h_captured,h_index) invalid()\nblock hexadecimal(x_captured:readbuf,x_index:usize,x_character:u8)\n  x_raw:u64 = int.cast(x_character) {\"mode\":\"wrap\"}\n  x_digit:u64 = call(x_raw) {\"function\":\"uuid_guid_v1_hex\"}\n  x_invalid:u64 = const() {\"value\":18446744073709551615}\n  x_valid:bool = compare.ne(x_digit,x_invalid)\n  branch x_valid next(x_captured,x_index) invalid()\nblock next(n_captured:readbuf,n_index:usize)\n  n_one:usize = const() {\"value\":1}\n  n_next:usize = int.add.wrap(n_index,n_one)\n  jump check(n_captured,n_next)\nblock valid()\n  yes:u64 = const() {\"value\":1}\n  ret(yes)\nblock invalid()\n  no:u64 = const() {\"value\":0}\n  ret(no)\nend\nfn native_linux_uuid_parse_v1(captured:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,output:mutbuf)\n  layout:u64 = const() {\"value\":0}\n  status:u64 = call(captured,output,layout) {\"function\":\"uuid_guid_v1_parse\"}\n  ret(status)\nend\nfn native_linux_guid_parse_v1(captured:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,output:mutbuf)\n  layout:u64 = const() {\"value\":1}\n  status:u64 = call(captured,output,layout) {\"function\":\"uuid_guid_v1_parse\"}\n  ret(status)\nend\nfn uuid_guid_v1_parse(captured:readbuf,output:mutbuf,layout:u64) -> (u64) effects(read,write,trap) entry(start)\nblock start(captured:readbuf,output:mutbuf,layout:u64)\n  input_length:usize = buffer.len(captured)\n  output_length:usize = buffer.len(output)\n  input_minimum:usize = const() {\"value\":36}\n  output_minimum:usize = const() {\"value\":16}\n  maximum:usize = const() {\"value\":9223372036854775807}\n  input_short:bool = compare.lt(input_length,input_minimum)\n  input_long:bool = compare.gt(input_length,maximum)\n  output_short:bool = compare.lt(output_length,output_minimum)\n  output_long:bool = compare.gt(output_length,maximum)\n  input_bad:bool = bool.or(input_short,input_long)\n  output_bad:bool = bool.or(output_short,output_long)\n  shape_bad:bool = bool.or(input_bad,output_bad)\n  branch shape_bad bad_shape() admitted(captured,output,layout)\nblock admitted(a_captured:readbuf,a_output:mutbuf,a_layout:u64)\n  a_valid:u64 = call(a_captured) {\"function\":\"native_linux_uuid_is_valid_v1\"}\n  a_one:u64 = const() {\"value\":1}\n  a_success:bool = compare.eq(a_valid,a_one)\n  branch a_success initialize(a_captured,a_output,a_layout) invalid()\nblock initialize(i_captured:readbuf,i_output:mutbuf,i_layout:u64)\n  i_zero:usize = const() {\"value\":0}\n  jump decode(i_captured,i_output,i_layout,i_zero)\nblock decode(d_captured:readbuf,d_output:mutbuf,d_layout:u64,d_index:usize)\n  d_limit:usize = const() {\"value\":16}\n  d_inside:bool = compare.lt(d_index,d_limit)\n  branch d_inside indexes(d_captured,d_output,d_layout,d_index) success()\nblock indexes(t_captured:readbuf,t_output:mutbuf,t_layout:u64,t_index:usize)\n  t_raw:u64 = int.cast(t_index) {\"mode\":\"wrap\"}\n  t_eight:u64 = const() {\"value\":8}\n  t_seven:u64 = const() {\"value\":7}\n  t_low:bool = compare.lt(t_raw,t_eight)\n  t_lane:u64 = bit.and(t_raw,t_seven)\n  t_shift:u64 = int.mul.wrap(t_lane,t_eight)\n  t_source_low:u64 = const() {\"value\":1156874287664333312}\n  t_source_high:u64 = const() {\"value\":2458998502589994259}\n  t_guid_low:u64 = const() {\"value\":434320308585955843}\n  t_guid_high:u64 = const() {\"value\":1084818905618843912}\n  t_sources:u64 = select(t_low,t_source_low,t_source_high)\n  t_destinations:u64 = select(t_low,t_guid_low,t_guid_high)\n  jump pair(t_captured,t_output,t_layout,t_index,t_sources,t_destinations,t_shift)\nblock pair(p_captured:readbuf,p_output:mutbuf,p_layout:u64,p_index:usize,p_sources:u64,p_destinations:u64,p_shift:u64)\n  p_source_shifted:u64 = int.shr.checked(p_sources,p_shift)\n  p_mask:u64 = const() {\"value\":255}\n  p_source_raw:u64 = bit.and(p_source_shifted,p_mask)\n  p_source:usize = int.cast(p_source_raw) {\"mode\":\"wrap\"}\n  p_one:usize = const() {\"value\":1}\n  p_source_next:usize = int.add.wrap(p_source,p_one)\n  p_high:u8 = buffer.load(p_captured,p_source)\n  p_low:u8 = buffer.load(p_captured,p_source_next)\n  p_high_raw:u64 = int.cast(p_high) {\"mode\":\"wrap\"}\n  p_low_raw:u64 = int.cast(p_low) {\"mode\":\"wrap\"}\n  p_high_value:u64 = call(p_high_raw) {\"function\":\"uuid_guid_v1_hex\"}\n  p_low_value:u64 = call(p_low_raw) {\"function\":\"uuid_guid_v1_hex\"}\n  p_four:u64 = const() {\"value\":4}\n  p_high_bits:u64 = int.shl.checked(p_high_value,p_four)\n  p_byte:u64 = bit.or(p_high_bits,p_low_value)\n  jump store(p_captured,p_output,p_layout,p_index,p_destinations,p_shift,p_byte)\nblock store(s_captured:readbuf,s_output:mutbuf,s_layout:u64,s_index:usize,s_destinations:u64,s_shift:u64,s_byte:u64)\n  s_destination_shifted:u64 = int.shr.checked(s_destinations,s_shift)\n  s_mask:u64 = const() {\"value\":255}\n  s_destination_raw:u64 = bit.and(s_destination_shifted,s_mask)\n  s_mapped:usize = int.cast(s_destination_raw) {\"mode\":\"wrap\"}\n  s_zero:u64 = const() {\"value\":0}\n  s_guid:bool = compare.ne(s_layout,s_zero)\n  s_destination:usize = select(s_guid,s_mapped,s_index)\n  s_character:u8 = int.cast(s_byte) {\"mode\":\"wrap\"}\n  _ = buffer.store(s_output,s_destination,s_character)\n  s_one:usize = const() {\"value\":1}\n  s_next:usize = int.add.wrap(s_index,s_one)\n  jump decode(s_captured,s_output,s_layout,s_next)\nblock success()\n  done:u64 = const() {\"value\":0}\n  ret(done)\nblock invalid()\n  einval:u64 = const() {\"value\":18446744073709551594}\n  ret(einval)\nblock bad_shape()\n  refused:u64 = const() {\"value\":18446744073709551360}\n  ret(refused)\nend\nfn uuid_guid_v1_hex(raw_character:u64) -> (u64) effects() entry(start)\nblock start(raw_character:u64)\n  character:u8 = int.cast(raw_character) {\"mode\":\"wrap\"}\n  mask:u8 = const() {\"value\":32}\n  zero:u8 = const() {\"value\":48}\n  nine:u8 = const() {\"value\":9}\n  a:u8 = const() {\"value\":97}\n  five:u8 = const() {\"value\":5}\n  ten:u8 = const() {\"value\":10}\n  jump classify(character,mask,zero,nine,a,five,ten)\nblock classify(c_character:u8,c_mask:u8,c_zero:u8,c_nine:u8,c_a:u8,c_five:u8,c_ten:u8)\n  s_fold:u8 = bit.or(c_character,c_mask)\n  s_dec:u8 = int.sub.wrap(c_character,c_zero)\n  s_isdec:bool = compare.le(s_dec,c_nine)\n  s_alpha:u8 = int.sub.wrap(s_fold,c_a)\n  s_isalpha:bool = compare.le(s_alpha,c_five)\n  s_valid:bool = bool.or(s_isdec,s_isalpha)\n  s_alphav:u8 = int.add.wrap(s_alpha,c_ten)\n  s_value:u8 = select(s_isdec,s_dec,s_alphav)\n  number:u64 = int.cast(s_value) {\"mode\":\"wrap\"}\n  minus_one:u64 = const() {\"value\":18446744073709551615}\n  result:u64 = select(s_valid,number,minus_one)\n  ret(result)\nend\n"
CHANGES={
 "drop-hyphen-validation":("  h_match:bool = compare.eq(h_character,h_dash)","  h_match:bool = compare.eq(h_character,h_character)"),
 "guid-no-swap":("  s_destination:usize = select(s_guid,s_mapped,s_index)","  s_destination:usize = select(s_guid,s_index,s_index)"),
 "write-before-validation":('  a_valid:u64 = call(a_captured) {"function":"native_linux_uuid_is_valid_v1"}',
  '  aw_zero:usize = const() {"value":0}\n  aw_byte:u8 = const() {"value":0}\n  _ = buffer.store(a_output,aw_zero,aw_byte)\n  a_valid:u64 = call(a_captured) {"function":"native_linux_uuid_is_valid_v1"}')
}
def require(condition,message):
 if not condition:raise ValueError(message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def identity(path):
 raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
def unique_object(pairs):
 result={}
 for key,value in pairs:
  require(key not in result,"Duplicate attribute")
  result[key]=value
 return result
def fixed_inputs():
 result=[]
 for path,size,blob,digest in PINS:
  local=ROOT/LOCKED/path;raw=local.read_bytes()
  require(len(raw)==size and sha(raw)==digest and git_blob(raw)==blob,"Original identity: "+path)
  result.append(dict(upstream_path=path,**identity(local)))
 raw=PARENT.read_bytes()
 require(len(raw)==9942 and sha(raw)==PARENT_SHA and git_blob(raw)==PARENT_GIT,"Complete hex parent identity")
 text=raw.decode("ascii");start=text.index("fn native_linux_hex_to_bin_v1(");end=text.index("\nend\n",start)+5
 body=text[start:end]
 renamed=body.replace("fn native_linux_hex_to_bin_v1(","fn "+HEX+"(",1)
 require(CORRECT.count(renamed)==1,"Only private hex function name may change")
 for table,name in ((SOURCE_INDEX,"source"),(GUID_INDEX,"guid")):
  for side,values in (("low",table[:8]),("high",table[8:])):
   packed=sum(value<<(8*i) for i,value in enumerate(values))
   marker='  t_'+name+'_'+side+':u64 = const() {"value":'+str(packed)+'}'
   require(CORRECT.count(marker)==1,"Packed index table "+name+"/"+side)
 require(sorted(GUID_INDEX)==list(range(16)),"GUID permutation")
 require(all(0<=x<=34 for x in SOURCE_INDEX),"Source pair offsets")
 return result
def template(variant="correct"):
 require(variant in VARIANTS,"Unknown variant")
 text=CORRECT
 if variant!="correct":
  before,after=CHANGES[variant];require(text.count(before)==1,"Variant edit is not unique")
  text=text.replace(before,after,1)
 return text.encode("ascii")
def operands(text):
 if not text:return []
 values=text.split(",")
 require(all(re.fullmatch(IDENTIFIER,value) for value in values),"Invalid operand list")
 return values
def parameters(text):
 if not text:return []
 values=[]
 for item in text.split(","):
  match=re.fullmatch("("+IDENTIFIER+r"):(u64|usize|u8|bool|readbuf|mutbuf)",item)
  require(match is not None,"Invalid parameter")
  values.append(match.groups())
 require(len({name for name,_ in values})==len(values),"Duplicate parameter")
 return values
def parse_structure(raw):
 text=raw.decode("ascii");lines=text.splitlines()
 require(raw.endswith(b"\n") and all(lines),"Empty line or missing final LF")
 require(lines[:2]==["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
                    "exports("+",".join(EXPORTS)+")"],"Profile or exports changed")
 functions=[];names=set();current=None;block=None
 numeric={"u64","usize","u8"}
 binary={"bit.and","bit.or","int.add.wrap","int.sub.wrap","int.mul.wrap","int.shl.checked","int.shr.checked"}
 compares={"compare.eq","compare.ne","compare.lt","compare.le","compare.gt","compare.ge"}
 for line in lines[2:]:
  match=re.fullmatch("fn ("+IDENTIFIER+r")\(([^()]*)\) -> \(u64\) effects\(([^()]*)\) entry\(start\)",line)
  if match:
   require(current is None,"Nested function")
   name,params,effects=match.groups();require(name not in names,"Duplicate function")
   effect_list=effects.split(",") if effects else []
   require(effect_list==[x for x in ("read","write","trap") if x in effect_list],"Invalid or repeated effects")
   names.add(name);current=dict(name=name,parameters=parameters(params),effects=effect_list,
    blocks={},definitions=set(),assignments=0,stores=0,terminators=0,edges=[],calls=[],loads=0)
   block=None;continue
  require(current is not None,"Line outside function")
  if line=="end":
   require(block is not None and block["terminator"] is not None,"Incomplete final block")
   require("start" in current["blocks"],"Missing entry")
   require(current["blocks"]["start"]["parameters"]==current["parameters"],"Entry parameters differ")
   functions.append(current);current=None;block=None;continue
  match=re.fullmatch("block ("+IDENTIFIER+r")\(([^()]*)\)",line)
  if match:
   require(block is None or block["terminator"] is not None,"Missing block terminator")
   name,params=match.groups();require(name not in current["blocks"],"Duplicate block")
   pairs=parameters(params)
   for value,kind in pairs:
    require(value not in current["definitions"],"Duplicate function-wide definition")
    current["definitions"].add(value)
   block=dict(name=name,parameters=pairs,locals=dict(pairs),statements=[],terminator=None)
   current["blocks"][name]=block;continue
  require(block is not None and block["terminator"] is None,"Statement outside open block")
  match=re.fullmatch(r"  ("+IDENTIFIER+r"):(u64|usize|u8|bool) = ([a-z][a-z0-9_.]*)\(([^()]*)\)(?: (\{.*\}))?",line)
  if match:
   name,kind,op,args,attrs=match.groups();args=operands(args)
   require(name not in current["definitions"],"Duplicate function-wide definition")
   require(all(value in block["locals"] for value in args),"Undefined block-local operand")
   types=[block["locals"][value] for value in args];attributes=json.loads(attrs,object_pairs_hook=unique_object) if attrs else {}
   if op=="const":
    limit={"u64":MASK64,"usize":MASK64,"u8":255}.get(kind)
    require(limit is not None and not args and set(attributes)=={"value"} and
            type(attributes["value"]) is int and 0<=attributes["value"]<=limit,"Invalid integer constant")
   elif op in binary:
    require(kind in numeric and types==[kind,kind] and not attributes,"Invalid integer operation")
   elif op in ("bool.and","bool.or"):
    require(kind=="bool" and types==["bool","bool"] and not attributes,"Invalid boolean operation")
   elif op=="select":
    require(kind in numeric|{"bool"} and types==["bool",kind,kind] and not attributes,"Invalid typed select")
   elif op in compares:
    require(kind=="bool" and len(types)==2 and types[0] in numeric and types[0]==types[1] and not attributes,"Invalid comparison")
   elif op=="int.cast":
    require(kind in numeric and len(types)==1 and types[0] in numeric and attributes=={"mode":"wrap"},"Invalid numeric cast")
   elif op=="buffer.len":
    require(kind=="usize" and len(types)==1 and types[0] in ("readbuf","mutbuf") and not attributes,"Invalid view length")
   elif op=="buffer.load":
    require(kind=="u8" and types==["readbuf","usize"] and not attributes and "read" in current["effects"],"Invalid readonly load")
    current["loads"]+=1
   elif op=="call":
    require(kind=="u64" and set(attributes)=={"function"} and type(attributes["function"]) is str,"Invalid internal call")
    current["calls"].append(dict(callee=attributes["function"],types=types,block=block["name"]))
   else:raise ValueError("Unsupported operation: "+op)
   block["statements"].append(dict(name=name,kind=kind,op=op,args=args,attrs=attributes))
   block["locals"][name]=kind;current["definitions"].add(name);current["assignments"]+=1
   continue
  match=re.fullmatch(r"  _ = buffer.store\(([^()]*)\)",line)
  if match:
   args=operands(match.group(1));require(all(value in block["locals"] for value in args),"Undefined store operand")
   require([block["locals"][value] for value in args]==["mutbuf","usize","u8"] and "write" in current["effects"],"Invalid mutable byte store")
   block["statements"].append(dict(name=None,kind=None,op="buffer.store",args=args,attrs={}))
   current["stores"]+=1;continue
  match=re.fullmatch(r"  ret\(("+IDENTIFIER+r")\)",line)
  if match:
   require(block["locals"].get(match.group(1))=="u64","Invalid return")
   block["terminator"]=("ret",match.group(1));current["terminators"]+=1;continue
  match=re.fullmatch(r"  jump ("+IDENTIFIER+r")\(([^()]*)\)",line)
  if match:
   target,args=match.groups();targets=[(target,operands(args))]
   terminator=("jump",target,operands(args))
  else:
   match=re.fullmatch(r"  branch ("+IDENTIFIER+r") ("+IDENTIFIER+r")\(([^()]*)\) ("+IDENTIFIER+r")\(([^()]*)\)",line)
   require(match is not None,"Malformed terminator")
   condition,left,la,right,ra=match.groups()
   require(block["locals"].get(condition)=="bool","Branch condition is not local bool")
   targets=[(left,operands(la)),(right,operands(ra))]
   terminator=("branch",condition,left,operands(la),right,operands(ra))
  for target,args in targets:
   require(all(value in block["locals"] for value in args),"Undefined edge operand")
   current["edges"].append(dict(source=block["name"],target=target,types=[block["locals"][value] for value in args]))
  block["terminator"]=terminator;current["terminators"]+=1
 require(current is None and functions,"Unclosed or missing function")
 by_name={fn["name"]:fn for fn in functions}
 require(set(by_name)==set((*EXPORTS,CONVERTER,HEX)),"Wrong complete function set")
 expected={EXPORTS[0]:["readbuf"],EXPORTS[1]:["readbuf","mutbuf"],EXPORTS[2]:["readbuf","mutbuf"],
           CONVERTER:["readbuf","mutbuf","u64"],HEX:["u64"]}
 expected_effects={EXPORTS[0]:["read","trap"],EXPORTS[1]:["read","write","trap"],
                  EXPORTS[2]:["read","write","trap"],CONVERTER:["read","write","trap"],HEX:[]}
 for fn in functions:
  require([kind for _,kind in fn["parameters"]]==expected[fn["name"]],"Wrong signature")
  require(fn["effects"]==expected_effects[fn["name"]],"Wrong function effects")
  for b in fn["blocks"].values():
   require(len(b["statements"])+1<=16,"More than16 operations including terminator")
   require(sum(2 if kind in ("readbuf","mutbuf") else 1 for _,kind in b["parameters"])<=16,"Block parameter word bound")
  for edge in fn["edges"]:
   require(edge["target"] in fn["blocks"],"Unknown block target")
   require(edge["types"]==[kind for _,kind in fn["blocks"][edge["target"]]["parameters"]],"Wrong edge arity or type")
  for call in fn["calls"]:
   require(call["callee"] in by_name,"External or unknown call")
   callee=by_name[call["callee"]]
   require(call["types"]==[kind for _,kind in callee["parameters"]],"Wrong call arity or type")
   require(set(callee["effects"])<=set(fn["effects"]),"Undeclared call effect")
  reached={"start"};pending=["start"]
  while pending:
   here=pending.pop()
   for edge in fn["edges"]:
    if edge["source"]==here and edge["target"] not in reached:
     reached.add(edge["target"]);pending.append(edge["target"])
  require(reached==set(fn["blocks"]),"Unreachable block")
 active=set();depths={}
 def depth(name):
  require(name not in active,"Recursive call")
  if name in depths:return depths[name]
  active.add(name);value=1+max((depth(row["callee"]) for row in by_name[name]["calls"]),default=0)
  active.remove(name);depths[name]=value;return value
 require(max(depth(name) for name in by_name)==4,"Changed maximum call depth")
 return by_name

def validate(raw):
 require(type(raw) is bytes,"Exact source bytes required")
 choices={template(name):name for name in VARIANTS}
 require(len(choices)==4,"Declared complete templates must be distinct")
 require(raw in choices,"Source differs from all four complete declared templates")
 tree=parse_structure(raw)
 rows=[dict(name=fn["name"],blocks=len(fn["blocks"]),assignment_operations=fn["assignments"],
            stores=fn["stores"],loads=fn["loads"],terminators=fn["terminators"],
            instructions=fn["assignments"]+fn["stores"]+fn["terminators"],
            definitions=len(fn["definitions"]),typed_edges=len(fn["edges"]),typed_internal_calls=len(fn["calls"]),
            maximum_block_instructions=max(len(b["statements"])+1 for b in fn["blocks"].values()),
            maximum_block_parameter_words=max(sum(2 if kind in ("readbuf","mutbuf") else 1
               for _,kind in b["parameters"]) for b in fn["blocks"].values()),
            callees=sorted({call["callee"] for call in fn["calls"]}),
            function_wide_definitions_unique=True,block_local_operands_typed=True)
       for fn in tree.values()]
 return dict(variant=choices[raw],functions=rows,complete_template_binding=True,
             all_CFG_instructions_and_edges_bound=True,general_unrestricted_HIA_verifier=False,
             external_imports=0,maximum_call_depth=4)
def generate(variant="correct"):
 fixed_inputs();raw=template(variant);validate(raw);return raw
def source_lock():
 fixed_inputs()
 return dict(schema="heptakernel.linux-uuid-guid-source-lock.v1",
  repository="gregkh/linux",commit=LINUX_COMMIT,
  files=[dict(upstream_path=path,local_path=LOCKED+"/"+path,bytes=size,git_blob=blob,sha256=digest,
              url="https://github.com/gregkh/linux/blob/"+LINUX_COMMIT+"/"+path)
         for path,size,blob,digest in PINS],
  entry_functions=["uuid_is_valid","uuid_parse","guid_parse"],
  private_dependencies=["__uuid_parse","guid_index","uuid_index","isxdigit","hex_to_bin"],
  compiled_originals=[],original_source_modifications=[],
  reference_originals=["lib/uuid.c","include/linux/uuid.h","lib/ctype.c","include/linux/ctype.h",
                       "lib/hexdump.c","include/linux/hex.h"],
  test_originals=["lib/tests/uuid_kunit.c"],
  upstream_parser_test_rows=dict(valid_strings=3,invalid_strings=3,
    parser_calls_in_original_test_functions=12,original_tests_executed=False,
    short_string="The unpadded third invalid string is outside this adapter shape. A separate padded root retaining its original NUL can compare original -EINVAL."),
  consumer_originals=["fs/efivarfs/inode.c"],
  consumer_calls={"efivarfs_valid_name":"uuid_is_valid","efivarfs_create":"guid_parse"},
  consumer_executed=False,
  helper_parent=dict(repository="TrillionniumFoundation/HeptaKernel",commit=PARENT_COMMIT,
    upstream_path="src/linux_hex_v1.hepta",local_path=str(PARENT.relative_to(ROOT)),
    bytes=9942,git_blob=PARENT_GIT,sha256=PARENT_SHA,
    derivation="Complete native_linux_hex_to_bin_v1 function body copied byte-for-byte except its single declaration name becomes uuid_guid_v1_hex.",
    no_external_provider=True,new_composition_not_yet_native_qualified=True),
  original_contract=dict(text_prefix_bytes=36,hyphen_offsets=[8,13,18,23],
    hexadecimal="ASCII 0..9, A..F, a..f; no version or variant-bit restrictions.",
    NUL_required=False,reads_byte_36=False,
    short_C_string="Original C may reject an earlier resident NUL or bad byte. A valid short prefix with no resident rejecting byte cannot be passed safely.",
    uuid_destination_index=list(range(16)),guid_destination_index=list(GUID_INDEX),
    source_pair_index=list(SOURCE_INDEX),unchanged_output_on_invalid_syntax=True),
  excluded_functions=["generate_random_uuid","generate_random_guid","uuid_gen","guid_gen","__uuid_gen_common"],
  random_generation_executed=False,
  scope="Complete selected upstream source/header/test/consumer bytes. This is not a host preprocessing closure. Only deterministic validation and parsing are implemented; no filesystem integration or random generation.",
  stage="source_only",compiler_calls=0,original_C_calls=0,native_calls=0,guest_calls=0)
def contract(raw):
 fixed_inputs();checked=validate(raw)
 require(checked["variant"]=="correct","ABI only describes correct subject")
 counts={name:sum(row[name] for row in checked["functions"])
         for name in ("blocks","assignment_operations","stores","loads","terminators","instructions")}
 counts["functions"]=len(checked["functions"])
 require(all(GUID_INDEX[GUID_INDEX[i]]==i for i in range(16)),"GUID permutation is not self-inverse")
 return dict(schema="heptakernel.native-linux-uuid-guid-abi.v1",
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
  profile="hepta.hia.program.disjoint.v1",
  exports={EXPORTS[0]:dict(parameters=[6],effects=10),
           EXPORTS[1]:dict(parameters=[6,7],effects=14),
           EXPORTS[2]:dict(parameters=[6,7],effects=14)},
  arguments={EXPORTS[0]:["captured:readbuf"],EXPORTS[1]:["captured:readbuf","output:mutbuf"],
             EXPORTS[2]:["captured:readbuf","output:mutbuf"]},
  register_words={EXPORTS[0]:2,EXPORTS[1]:4,EXPORTS[2]:4},result="u64",external_imports=0,
  capture=dict(minimum=36,maximum=INT64_MAX,reads_only_prefix_bytes=36,
    terminator_required=False,byte_36_read=False,
    suffix="All bytes at offsets>=36 are retained in the complete readonly root and never loaded.",
    shape_failure="Validation returns0; parsing returns HIA_BAD_SHAPE. No data load/store occurs.",
    short_NUL_string="A conservative adapter refusal even when original C could reject an earlier NUL safely; not a claim about original C's minimum allocation."),
  validation=dict(valid_result=1,invalid_result=0,shape_refusal_result=0,
    shape_and_syntax_results_overlap=True,
    original_entry_count="A reference wrapper must derive entry from shape, never from the0/1 return.",
    hyphen_offsets=[8,13,18,23],hexadecimal="ASCII decimal or A..F/a..f",version_and_variant_unrestricted=True),
  output=dict(minimum=16,maximum=INT64_MAX,changed_prefix_bytes=16,
    suffix_unchanged=True,success_status=0,
    failure_returns=dict(invalid_syntax=EINVAL,shape_refusal=HIA_BAD_SHAPE),
    failure_preserves_entire_output_root=True,
    stores="Sixteen byte stores in original pair order after complete validation; no atomic hardware-store claim.",
    uuid_destination_index=list(range(16)),guid_destination_index=list(GUID_INDEX),
    guid_permutation=True,guid_permutation_self_inverse=True),
  input_is_readonly=True,stable_disjoint_views_required=True,
  preconditions=["Every admitted view's complete declared length is resident for the call.",
    "The captured input remains stable for validation and conversion.",
    "The output root is exclusively mutable and physically disjoint from the captured input.",
    "No user pointer, concurrent mutation, ownership transfer, page fault recovery, or physical address is modeled."],
  admission_order=["Check complete input/output view lengths without data access.",
    "Validate the entire36-byte prefix, returning immediately on the first syntax mismatch.",
    "On success, reread32 hex bytes in original source-pair order and store16 decoded bytes.",
    "Return success; preserve both complete suffixes."],
  source_bounds=dict(maximum_call_depth=4,recursive_calls=0,validation_iterations=36,decode_iterations=16,
    maximum_input_load_index=35,maximum_output_store_index=15,
    successful_validation_input_loads=36,successful_parse_input_loads=68,successful_parse_stores=16,
    rejected_shape_data_loads=0,rejected_shape_data_stores=0,
    index_table_shift="(index &7)*8 is one of0,8,...56; decoded high nibble shifts by4.",
    scalar_hex_helper="The complete existing u8-normalizing scalar implementation is retained with only its function name changed."),
  source_binding=dict(complete_correct_template=True,complete_three_declared_variants=True,
    all_instructions_and_CFG_edges_bound=True,typed_CFG_and_call_checks=True,general_unrestricted_HIA_verifier=False),
  reference=dict(repository="gregkh/linux",commit=LINUX_COMMIT,lock=str(LOCK.relative_to(ROOT))),
  qualification_variants=list(VARIANTS[1:]),qualification_stage="source_only",
  compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0,default_runtime_adopted=False,
  machine_stack_measured=False,unchanged_native_stack_budget=65536,full_linux_acceptance="HOLD")
def structural_controls():
 raw=template();bad=[]
 def add(label,before,after,typed=False):
  left=before.encode("ascii");right=after.encode("ascii")
  require(raw.count(left)==1,"Control edit not unique: "+label)
  bad.append((label,raw.replace(left,right,1),typed))
 add("validation-shape-bypass","  branch bad invalid() initialize(captured)","  jump initialize(captured)")
 add("parse-shape-bypass","  branch shape_bad bad_shape() admitted(captured,output,layout)","  jump admitted(captured,output,layout)")
 add("parse-full-validation-bypass","  branch a_success initialize(a_captured,a_output,a_layout) invalid()",
     "  jump initialize(a_captured,a_output,a_layout)")
 add("validation-prefix35",'  limit:usize = const() {"value":36}','  limit:usize = const() {"value":35}')
 add("parse-output-minimum15",'  output_minimum:usize = const() {"value":16}','  output_minimum:usize = const() {"value":15}')
 add("input-length-upper-bound",'  maximum:usize = const() {"value":9223372036854775807}\n  short:bool',
     '  maximum:usize = const() {"value":18446744073709551615}\n  short:bool')
 add("hyphen-character",'  h_dash:u8 = const() {"value":45}','  h_dash:u8 = const() {"value":46}')
 add("source-index-table",'  t_source_low:u64 = const() {"value":1156874287664333312}',
     '  t_source_low:u64 = const() {"value":1156874287664333313}')
 add("guid-index-table",'  t_guid_low:u64 = const() {"value":434320308585955843}',
     '  t_guid_low:u64 = const() {"value":434320308585955842}')
 add("shape-errno-conflation",'  refused:u64 = const() {"value":18446744073709551360}',
     '  refused:u64 = const() {"value":18446744073709551594}')
 add("duplicate-block-parameter","block check(c_captured:readbuf,c_index:usize)",
     "block check(c_captured:readbuf,c_index:usize,c_index:usize)",True)
 add("block-param-SSA-collision","  length:usize = buffer.len(captured)","  captured:usize = buffer.len(captured)",True)
 add("wrong-comparison-result-type","  h_match:bool = compare.eq(h_character,h_dash)",
     "  h_match:u64 = compare.eq(h_character,h_dash)",True)
 add("edge-arity","  jump check(i_captured,zero)","  jump check(i_captured)",True)
 add("edge-target","  jump check(i_captured,zero)","  jump nonexistent(i_captured,zero)",True)
 add("unknown-callee",'  x_digit:u64 = call(x_raw) {"function":"uuid_guid_v1_hex"}',
     '  x_digit:u64 = call(x_raw) {"function":"external_unknown"}',True)
 add("write-effect-removed",
     "fn uuid_guid_v1_parse(captured:readbuf,output:mutbuf,layout:u64) -> (u64) effects(read,write,trap) entry(start)",
     "fn uuid_guid_v1_parse(captured:readbuf,output:mutbuf,layout:u64) -> (u64) effects(read,trap) entry(start)",True)
 add("missing-block-terminator","  ret(yes)\nblock invalid()","block invalid()",True)
 add("duplicate-attribute",'  h_dash:u8 = const() {"value":45}','  h_dash:u8 = const() {"value":45,"value":45}',True)
 add("bool-select-type","  s_destination:usize = select(s_guid,s_mapped,s_index)",
     "  s_destination:usize = select(s_index,s_mapped,s_index)",True)
 bad.extend([("missing-final-LF",raw[:-1],True),("extra-empty-line",raw+b"\n",True),
             ("empty-source",b"",True)])
 result=[]
 for label,changed,typed in bad:
  try:validate(changed)
  except (ValueError,UnicodeError) as error:binding_error=str(error)
  else:raise ValueError("Changed source admitted: "+label)
  typed_error=None
  if typed:
   try:parse_structure(changed)
   except (ValueError,UnicodeError) as error:typed_error=str(error)
   else:raise ValueError("Typed malformed source admitted: "+label)
  result.append(dict(label=label,rejected=True,complete_binding_error=binding_error,
                     independent_typed_parser_rejection_required=typed,typed_parser_error=typed_error,
                     changed_sha256=sha(changed),changed_bytes=len(changed)))
 return result
def canonical(value):return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode("utf-8")
def check():
 fixed_inputs();raw=generate()
 require(SOURCE.read_bytes()==raw,"Source differs from complete correct template")
 require(ABI.read_bytes()==canonical(contract(raw)),"ABI bytes differ")
 require(LOCK.read_bytes()==canonical(source_lock()),"Source lock bytes differ")
 variants={name:dict(sha256=sha(generate(name)),bytes=len(generate(name)),
                     structural=validate(generate(name))) for name in VARIANTS}
 controls=structural_controls()
 return dict(schema="heptakernel.uuid-guid-author-source-check.v1",status="PASS_SOURCE_ONLY",
  source=identity(SOURCE),author=identity(Path(__file__).resolve()),abi=identity(ABI),source_lock=identity(LOCK),
  helper_parent=identity(PARENT),originals=fixed_inputs(),variants=variants,
  malformed_source_rejections=len(controls),typed_parser_rejections=sum(c["independent_typed_parser_rejection_required"] for c in controls),
  controls=controls,compiler_calls=0,subject_library_loads=0,native_calls=0,original_C_calls=0,guest_calls=0,
  HIA_interpretation=False,machine_stack_not_yet_measured=True)
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 mode=parser.add_mutually_exclusive_group(required=True)
 mode.add_argument("--write",action="store_true");mode.add_argument("--check",action="store_true")
 parser.add_argument("--report",type=Path)
 args=parser.parse_args()
 if args.write:
  raw=generate();outputs={SOURCE:raw,ABI:canonical(contract(raw)),LOCK:canonical(source_lock())}
  for path,value in outputs.items():
   path.parent.mkdir(parents=True,exist_ok=True)
   with path.open("xb") as stream:stream.write(value)
 report=check()
 if args.report:
  args.report.parent.mkdir(parents=True,exist_ok=True)
  with args.report.open("xb") as stream:stream.write(canonical(report))
 print(json.dumps(dict(status=report["status"],source=report["source"],abi=report["abi"],
                       source_lock=report["source_lock"],variants=len(VARIANTS),
                       malformed_source_rejections=report["malformed_source_rejections"],
                       typed_parser_rejections=report["typed_parser_rejections"],
                       compiler_calls=0,native_calls=0),sort_keys=True))
if __name__=="__main__":main()
