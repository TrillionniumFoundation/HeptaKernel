#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded Linux strnchrnul and destructive strsep with owned cursor state."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_string_token_v1.hepta"
ABI=ROOT/"compatibility/native-linux-string-token-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-string-token-v1-linux-source-lock.json"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
MAIN_REVIEWED="66f0b7fcca2ecada6a00c9b4f8a12e1296c064d3"
MASK64=(1<<64)-1
MAX_VIEW=(1<<63)-1
HIA_BAD_SHAPE=(-256)&MASK64
BAD_SHAPE=HIA_BAD_SHAPE
NULL=MASK64
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
PINS=json.loads("[{\"bytes\":18566,\"commit\":\"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\"git_blob\":\"a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c\",\"local_path\":\"tests/linux_reference/string_token_v1_locked/lib/string.c\",\"repository\":\"gregkh/linux\",\"role\":\"complete-original-function-source\",\"sha256\":\"708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497\",\"upstream_path\":\"lib/string.c\"},{\"bytes\":19201,\"commit\":\"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\"git_blob\":\"5702daca4326b7ebbfcecf6a84f710fe75ef8542\",\"local_path\":\"tests/linux_reference/string_token_v1_locked/include/linux/string.h\",\"repository\":\"gregkh/linux\",\"role\":\"complete-original-public-header\",\"sha256\":\"4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5\",\"upstream_path\":\"include/linux/string.h\"},{\"bytes\":13789,\"commit\":\"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\"git_blob\":\"dd9aa0635fa5616975b7c30d326ce54b11bf149f\",\"local_path\":\"tests/linux_reference/string_token_v1_locked/lib/bitmap-str.c\",\"repository\":\"gregkh/linux\",\"role\":\"read-only-real-consumer-evidence\",\"sha256\":\"ed21695664478be6a386bfd0e20ed2986d93fd01ab287553eb0d2c7a2d8c492b\",\"upstream_path\":\"lib/bitmap-str.c\"},{\"bytes\":8045,\"commit\":\"7595a62d45ee1a2297eafa5f2ef5d0a45142d84d\",\"git_blob\":\"4fd52ed154b4e81984cdb7119669846263446623\",\"local_path\":\"tests/linux_reference/string_token_v1_locked/block/partitions/cmdline.c\",\"repository\":\"gregkh/linux\",\"role\":\"read-only-real-consumer-evidence\",\"sha256\":\"3141ba42809cf9f5370092bfafc35e15fa14f76782d9189e25122fd456e9ac66\",\"upstream_path\":\"block/partitions/cmdline.c\"},{\"bytes\":53433,\"git_blob\":\"81049b7fb536c4aea9ac92e04a0164f4f7f23e0d\",\"local_path\":\"tests/fixtures/linux_string_token_v1/typed-author-parent.py.txt\",\"origin_kind\":\"reviewed-frozen-local-source\",\"origin_path\":\"/home/qq/heptakernel-b6dee9659703/string-util-v2/repo/tools/author_linux_string_util_v1.py\",\"role\":\"typed-CFG-and-view-origin-parser-donor\",\"sha256\":\"9f748333057ab6df3d0786aea0736f9f73bffa5f400486cea90ccbe9ade61e74\"},{\"bytes\":8212,\"commit\":\"66f0b7fcca2ecada6a00c9b4f8a12e1296c064d3\",\"git_blob\":\"c0a18ef3c9fca067d7a01bdfbb6ce15eb36b4931\",\"local_path\":\"tests/fixtures/linux_string_token_v1/span-parent.hepta.txt\",\"repository\":\"TrillionniumFoundation/HeptaKernel\",\"role\":\"existing-search-ABI-and-backend-pattern-reference\",\"sha256\":\"91de82a993aa9018271f0340fbb6ff740985a5f2bf981aa293075ed47bfa4f8c\",\"upstream_path\":\"src/linux_string_span_v1.hepta\"}]")
REGION_SPECS=json.loads("[{\"function\":\"strchr\",\"upstream_path\":\"lib/string.c\",\"byte_offset\":6794,\"bytes\":120,\"text\":\"char *strchr(const char *s, int c)\\n{\\n\\tfor (; *s != (char)c; ++s)\\n\\t\\tif (*s == '\\\\0')\\n\\t\\t\\treturn NULL;\\n\\treturn (char *)s;\\n}\\n\"},{\"function\":\"strnchrnul\",\"upstream_path\":\"lib/string.c\",\"byte_offset\":7747,\"bytes\":123,\"text\":\"char *strnchrnul(const char *s, size_t count, int c)\\n{\\n\\twhile (count-- && *s && *s != (char)c)\\n\\t\\ts++;\\n\\treturn (char *)s;\\n}\\n\"},{\"function\":\"strpbrk\",\"upstream_path\":\"lib/string.c\",\"byte_offset\":10060,\"bytes\":166,\"text\":\"char *strpbrk(const char *cs, const char *ct)\\n{\\n\\tconst char *sc;\\n\\n\\tfor (sc = cs; *sc != '\\\\0'; ++sc) {\\n\\t\\tif (strchr(ct, *sc))\\n\\t\\t\\treturn (char *)sc;\\n\\t}\\n\\treturn NULL;\\n}\\n\"},{\"function\":\"strsep\",\"upstream_path\":\"lib/string.c\",\"byte_offset\":10663,\"bytes\":195,\"text\":\"char *strsep(char **s, const char *ct)\\n{\\n\\tchar *sbegin = *s;\\n\\tchar *end;\\n\\n\\tif (sbegin == NULL)\\n\\t\\treturn NULL;\\n\\n\\tend = strpbrk(sbegin, ct);\\n\\tif (end)\\n\\t\\t*end++ = '\\\\0';\\n\\t*s = end;\\n\\treturn sbegin;\\n}\\n\"}]")
EXPORTS=json.loads("[\"native_linux_strnchrnul_v1\",\"native_linux_strsep_v1\"]")
SIGNATURES=json.loads("{\"native_linux_strnchrnul_v1\":[\"readbuf\",\"u64\",\"u64\"],\"native_linux_strsep_v1\":[\"mutbuf\",\"readbuf\",\"mutbuf\"],\"string_token_v1_load_cursor\":[\"mutbuf\"],\"string_token_v1_store_cursor\":[\"mutbuf\",\"u64\"]}")
EFFECTS=json.loads("{\"native_linux_strnchrnul_v1\":[\"read\",\"trap\"],\"native_linux_strsep_v1\":[\"read\",\"write\",\"trap\"],\"string_token_v1_load_cursor\":[\"read\",\"trap\"],\"string_token_v1_store_cursor\":[\"write\",\"trap\"]}")
CHANGES=json.loads("{\"search-count-inclusive\":{\"function\":\"native_linux_strnchrnul_v1\",\"before\":\"  v5:bool = compare.lt(loop_index,loop_count)\",\"after\":\"  v5:bool = compare.le(loop_index,loop_count)\"},\"separator-no-advance\":{\"function\":\"native_linux_strsep_v1\",\"before\":\"  v35:u64 = const() {\\\"value\\\":1}\",\"after\":\"  v35:u64 = const() {\\\"value\\\":0}\"},\"separator-drop-final-token\":{\"function\":\"native_linux_strsep_v1\",\"before\":\"  ret(absent_begin)\",\"after\":\"  ret(v38)\"}}")
VARIANTS=('correct',*CHANGES)
CORRECT="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_strnchrnul_v1,native_linux_strsep_v1)\nfn native_linux_strnchrnul_v1(root:readbuf,value:u64,count:u64) -> (u64) effects(read,trap) entry(start)\nblock start(root:readbuf,value:u64,count:u64)\n  v0:usize = buffer.len(root)\n  v1:usize = const() {\"value\":9223372036854775807}\n  v2:bool = compare.gt(v0,v1)\n  v3:u8 = int.cast(value) {\"mode\":\"wrap\"}\n  v4:u64 = const() {\"value\":0}\n  branch v2 invalid() loop(root,v3,count,v4)\nblock loop(loop_root:readbuf,loop_value:u8,loop_count:u64,loop_index:u64)\n  v5:bool = compare.lt(loop_index,loop_count)\n  branch v5 bounds(loop_root,loop_value,loop_count,loop_index) finish(loop_index)\nblock bounds(bounds_root:readbuf,bounds_value:u8,bounds_count:u64,bounds_index:u64)\n  v6:usize = buffer.len(bounds_root)\n  v7:u64 = int.cast(v6) {\"mode\":\"wrap\"}\n  v8:bool = compare.lt(bounds_index,v7)\n  branch v8 load(bounds_root,bounds_value,bounds_count,bounds_index) invalid()\nblock load(load_root:readbuf,load_value:u8,load_count:u64,load_index:u64)\n  v9:usize = int.cast(load_index) {\"mode\":\"wrap\"}\n  v10:u8 = buffer.load(load_root,v9)\n  v11:u8 = const() {\"value\":0}\n  v12:bool = compare.eq(v10,v11)\n  v13:bool = compare.eq(v10,load_value)\n  v14:bool = bool.or(v12,v13)\n  branch v14 finish(load_index) advance(load_root,load_value,load_count,load_index)\nblock advance(advance_root:readbuf,advance_value:u8,advance_count:u64,advance_index:u64)\n  v15:u64 = const() {\"value\":1}\n  v16:u64 = int.add.wrap(advance_index,v15)\n  jump loop(advance_root,advance_value,advance_count,v16)\nblock finish(finish_index:u64)\n  ret(finish_index)\nblock invalid()\n  v17:u64 = const() {\"value\":18446744073709551360}\n  ret(v17)\nend\nfn native_linux_strsep_v1(source:mutbuf,delimiters:readbuf,cursor:mutbuf) -> (u64) effects(read,write,trap) entry(start)\nblock start(source:mutbuf,delimiters:readbuf,cursor:mutbuf)\n  v0:usize = buffer.len(source)\n  v1:usize = buffer.len(delimiters)\n  v2:usize = buffer.len(cursor)\n  v3:usize = const() {\"value\":9223372036854775807}\n  v4:usize = const() {\"value\":8}\n  v5:bool = compare.gt(v0,v3)\n  v6:bool = compare.gt(v1,v3)\n  v7:bool = compare.ne(v2,v4)\n  v8:bool = bool.or(v5,v6)\n  v9:bool = bool.or(v8,v7)\n  branch v9 invalid() read_cursor(source,delimiters,cursor)\nblock read_cursor(read_cursor_source:mutbuf,read_cursor_delimiters:readbuf,read_cursor_cursor:mutbuf)\n  v10:u64 = call(read_cursor_cursor) {\"function\":\"string_token_v1_load_cursor\"}\n  v11:u64 = const() {\"value\":18446744073709551615}\n  v12:bool = compare.eq(v10,v11)\n  branch v12 null() outer(read_cursor_source,read_cursor_delimiters,read_cursor_cursor,v10,v10)\nblock outer(outer_source:mutbuf,outer_delimiters:readbuf,outer_cursor:mutbuf,outer_begin:u64,outer_index:u64)\n  v13:usize = buffer.len(outer_source)\n  v14:u64 = int.cast(v13) {\"mode\":\"wrap\"}\n  v15:bool = compare.lt(outer_index,v14)\n  branch v15 inspect(outer_source,outer_delimiters,outer_cursor,outer_begin,outer_index) invalid()\nblock inspect(inspect_source:mutbuf,inspect_delimiters:readbuf,inspect_cursor:mutbuf,inspect_begin:u64,inspect_index:u64)\n  v16:usize = int.cast(inspect_index) {\"mode\":\"wrap\"}\n  v17:u8 = buffer.load(inspect_source,v16)\n  v18:u8 = const() {\"value\":0}\n  v19:bool = compare.eq(v17,v18)\n  v20:u64 = const() {\"value\":0}\n  branch v19 absent(inspect_cursor,inspect_begin) inner(inspect_source,inspect_delimiters,inspect_cursor,inspect_begin,inspect_index,v17,v20)\nblock inner(inner_source:mutbuf,inner_delimiters:readbuf,inner_cursor:mutbuf,inner_begin:u64,inner_index:u64,inner_byte:u8,inner_position:u64)\n  v21:usize = buffer.len(inner_delimiters)\n  v22:u64 = int.cast(v21) {\"mode\":\"wrap\"}\n  v23:bool = compare.lt(inner_position,v22)\n  branch v23 set_load(inner_source,inner_delimiters,inner_cursor,inner_begin,inner_index,inner_byte,inner_position) invalid()\nblock set_load(set_load_source:mutbuf,set_load_delimiters:readbuf,set_load_cursor:mutbuf,set_load_begin:u64,set_load_index:u64,set_load_byte:u8,set_load_position:u64)\n  v24:usize = int.cast(set_load_position) {\"mode\":\"wrap\"}\n  v25:u8 = buffer.load(set_load_delimiters,v24)\n  v26:u8 = const() {\"value\":0}\n  v27:bool = compare.eq(v25,v26)\n  branch v27 advance_source(set_load_source,set_load_delimiters,set_load_cursor,set_load_begin,set_load_index) set_compare(set_load_source,set_load_delimiters,set_load_cursor,set_load_begin,set_load_index,set_load_byte,set_load_position,v25)\nblock set_compare(set_compare_source:mutbuf,set_compare_delimiters:readbuf,set_compare_cursor:mutbuf,set_compare_begin:u64,set_compare_index:u64,set_compare_byte:u8,set_compare_position:u64,set_compare_delimiter:u8)\n  v28:bool = compare.eq(set_compare_byte,set_compare_delimiter)\n  branch v28 matched(set_compare_source,set_compare_cursor,set_compare_begin,set_compare_index) advance_set(set_compare_source,set_compare_delimiters,set_compare_cursor,set_compare_begin,set_compare_index,set_compare_byte,set_compare_position)\nblock advance_set(advance_set_source:mutbuf,advance_set_delimiters:readbuf,advance_set_cursor:mutbuf,advance_set_begin:u64,advance_set_index:u64,advance_set_byte:u8,advance_set_position:u64)\n  v29:u64 = const() {\"value\":1}\n  v30:u64 = int.add.wrap(advance_set_position,v29)\n  jump inner(advance_set_source,advance_set_delimiters,advance_set_cursor,advance_set_begin,advance_set_index,advance_set_byte,v30)\nblock advance_source(advance_source_source:mutbuf,advance_source_delimiters:readbuf,advance_source_cursor:mutbuf,advance_source_begin:u64,advance_source_index:u64)\n  v31:u64 = const() {\"value\":1}\n  v32:u64 = int.add.wrap(advance_source_index,v31)\n  jump outer(advance_source_source,advance_source_delimiters,advance_source_cursor,advance_source_begin,v32)\nblock matched(matched_source:mutbuf,matched_cursor:mutbuf,matched_begin:u64,matched_index:u64)\n  v33:usize = int.cast(matched_index) {\"mode\":\"wrap\"}\n  v34:u8 = const() {\"value\":0}\n  _ = buffer.store(matched_source,v33,v34)\n  v35:u64 = const() {\"value\":1}\n  v36:u64 = int.add.wrap(matched_index,v35)\n  v37:u64 = call(matched_cursor,v36) {\"function\":\"string_token_v1_store_cursor\"}\n  ret(matched_begin)\nblock absent(absent_cursor:mutbuf,absent_begin:u64)\n  v38:u64 = const() {\"value\":18446744073709551615}\n  v39:u64 = call(absent_cursor,v38) {\"function\":\"string_token_v1_store_cursor\"}\n  ret(absent_begin)\nblock null()\n  v40:u64 = const() {\"value\":18446744073709551615}\n  ret(v40)\nblock invalid()\n  v41:u64 = const() {\"value\":18446744073709551360}\n  ret(v41)\nend\nfn string_token_v1_load_cursor(cursor:mutbuf) -> (u64) effects(read,trap) entry(start)\nblock start(cursor:mutbuf)\n  v0:usize = const() {\"value\":0}\n  v1:u64 = const() {\"value\":0}\n  jump check(cursor,v0,v1)\nblock check(check_cursor:mutbuf,check_index:usize,check_accumulator:u64)\n  v2:usize = const() {\"value\":8}\n  v3:bool = compare.lt(check_index,v2)\n  branch v3 load(check_cursor,check_index,check_accumulator) finish(check_accumulator)\nblock load(load_cursor:mutbuf,load_index:usize,load_accumulator:u64)\n  v4:u8 = buffer.load(load_cursor,load_index)\n  v5:u64 = int.cast(v4) {\"mode\":\"wrap\"}\n  v6:u64 = int.cast(load_index) {\"mode\":\"wrap\"}\n  v7:u64 = const() {\"value\":8}\n  v8:u64 = int.mul.wrap(v6,v7)\n  v9:u64 = int.shl.checked(v5,v8)\n  v10:u64 = bit.or(load_accumulator,v9)\n  v11:usize = const() {\"value\":1}\n  v12:usize = int.add.wrap(load_index,v11)\n  jump check(load_cursor,v12,v10)\nblock finish(finish_accumulator:u64)\n  ret(finish_accumulator)\nend\nfn string_token_v1_store_cursor(cursor:mutbuf,value:u64) -> (u64) effects(write,trap) entry(start)\nblock start(cursor:mutbuf,value:u64)\n  v0:usize = const() {\"value\":0}\n  jump check(cursor,value,v0)\nblock check(check_cursor:mutbuf,check_value:u64,check_index:usize)\n  v1:usize = const() {\"value\":8}\n  v2:bool = compare.lt(check_index,v1)\n  branch v2 write(check_cursor,check_value,check_index) finish()\nblock write(write_cursor:mutbuf,write_value:u64,write_index:usize)\n  v3:u64 = int.cast(write_index) {\"mode\":\"wrap\"}\n  v4:u64 = const() {\"value\":8}\n  v5:u64 = int.mul.wrap(v3,v4)\n  v6:u64 = int.shr.checked(write_value,v5)\n  v7:u8 = int.cast(v6) {\"mode\":\"wrap\"}\n  _ = buffer.store(write_cursor,write_index,v7)\n  v8:usize = const() {\"value\":1}\n  v9:usize = int.add.wrap(write_index,v8)\n  jump check(write_cursor,write_value,v9)\nblock finish()\n  v10:u64 = const() {\"value\":0}\n  ret(v10)\nend\n"

def require(condition,message):
 if not condition:raise ValueError(message)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

def unique_object(pairs):
 result={}
 for key,value in pairs:
  require(key not in result,"Duplicate attribute")
  result[key]=value
 return result

def replace_function(text,name,before,after):
 start=text.index("fn "+name+"(");end=text.index("\nend\n",start)+5
 body=text[start:end]
 require(body.count(before)==1,"Function-scoped edit is not unique: "+name)
 return text[:start]+body.replace(before,after,1)+text[end:]

def template(variant="correct"):
 require(variant in VARIANTS,"Unknown variant")
 text=CORRECT
 if variant!="correct":
  change=CHANGES[variant]
  text=replace_function(text,change["function"],change["before"],change["after"])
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

def verify_view_origins(fn):
 """Require one fixed entry-view origin at each block view parameter."""
 views={"readbuf","mutbuf"}
 origins={"start":{name:name for name,kind in fn["parameters"] if kind in views}}
 pending=["start"]
 while pending:
  source=pending.pop();block=fn["blocks"][source];available=origins[source]
  for statement in block["statements"]:
   require(statement["kind"] not in views,"View-valued expressions need an explicit origin rule")
  term=block["terminator"]
  if term[0]=="ret":targets=[]
  elif term[0]=="jump":targets=[(term[1],term[2])]
  else:
   require(term[0]=="branch","Unknown origin-transfer terminator")
   targets=[(term[2],term[3]),(term[4],term[5])]
  for target,args in targets:
   mapped={}
   for (formal,kind),actual in zip(fn["blocks"][target]["parameters"],args,strict=True):
    if kind in views:
     require(actual in available,"Undefined view origin: "+fn["name"]+"/"+source+"/"+actual)
     mapped[formal]=available[actual]
   if target in origins:
    require(set(mapped)==set(origins[target]),"Incomplete block view-origin binding")
    for formal,origin in mapped.items():
     require(origins[target][formal]==origin,
             "View origin conflict: "+fn["name"]+"/"+target+"/"+formal)
   else:
    origins[target]=mapped;pending.append(target)
 require(set(origins)==set(fn["blocks"]),"Unreachable origin-transfer block")
 return origins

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
    require(kind=="u8" and types in (["readbuf","usize"],["mutbuf","usize"]) and not attributes and "read" in current["effects"] and "trap" in current["effects"],"Invalid resident-view load")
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
   require([block["locals"][value] for value in args]==["mutbuf","usize","u8"] and "write" in current["effects"] and "trap" in current["effects"],"Invalid mutable byte store")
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
 require(set(by_name)==set(SIGNATURES),"Wrong complete function set")
 expected=SIGNATURES
 expected_effects=EFFECTS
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
  verify_view_origins(fn)
 active=set();depths={}
 def depth(name):
  require(name not in active,"Recursive call")
  if name in depths:return depths[name]
  active.add(name);value=1+max((depth(row["callee"]) for row in by_name[name]["calls"]),default=0)
  active.remove(name);depths[name]=value;return value
 require(max(depth(name) for name in by_name)==2,"Changed maximum call depth")
 return by_name

def canonical(value):
 return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode("ascii")
def bytes_identity(raw):
 return dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
def fixed_inputs():
 for pin in PINS:
  raw=(ROOT/pin["local_path"]).read_bytes()
  require(bytes_identity(raw)=={key:pin[key] for key in ("bytes","sha256","git_blob")},"Fixed source changed: "+pin["local_path"])
 original=(ROOT/"tests/linux_reference/string_token_v1_locked/lib/string.c").read_bytes()
 for row in REGION_SPECS:
  raw=original[row["byte_offset"]:row["byte_offset"]+row["bytes"]]
  require(raw==row["text"].encode("ascii"),"Complete original function region changed")
 parent=(ROOT/"tests/fixtures/linux_string_token_v1/typed-author-parent.py.txt").read_text()
 current=Path(__file__).read_text()
 def functions(text):
  lines=text.splitlines(keepends=True)
  return {node.name:"".join(lines[node.lineno-1:node.end_lineno]) for node in ast.parse(text).body if isinstance(node,ast.FunctionDef)}
 old,new=functions(parent),functions(current)
 for name in ("operands","parameters","verify_view_origins"):
  require(old[name]==new[name],"Unchanged typed-parser donor differs: "+name)
 before='require(max(depth(name) for name in by_name)==3,"Changed maximum call depth")'
 after=before.replace("==3","==2")
 require(old["parse_structure"].count(before)==1,"Donor call-depth binding differs")
 require(old["parse_structure"].replace(before,after)==new["parse_structure"],"Typed CFG parser differs beyond declared depth")
 return [dict(pin) for pin in PINS]
def validate(raw):
 require(type(raw) is bytes,"Exact source bytes required")
 choices={template(variant):variant for variant in VARIANTS}
 require(len(choices)==4 and raw in choices,"Source differs from all four complete declared templates")
 tree=parse_structure(raw)
 rows=[dict(name=fn["name"],blocks=len(fn["blocks"]),assignment_operations=fn["assignments"],
            stores=fn["stores"],loads=fn["loads"],terminators=fn["terminators"],
            instructions=fn["assignments"]+fn["stores"]+fn["terminators"],
            maximum_block_instructions=max(len(b["statements"])+1 for b in fn["blocks"].values()),
            maximum_block_parameter_words=max(sum(2 if kind in ("readbuf","mutbuf") else 1 for _,kind in b["parameters"]) for b in fn["blocks"].values()),
            function_wide_definitions_unique=True,block_local_operands_typed=True,
            view_origins_fixed_per_block_parameter=True)
       for fn in tree.values()]
 return dict(variant=choices[raw],functions=rows,complete_template_binding=True,
             all_CFG_instructions_and_edges_bound=True,external_imports=0,maximum_call_depth=2,
             general_unrestricted_HIA_verifier=False)
def generate(variant="correct"):
 fixed_inputs();raw=template(variant);validate(raw);return raw
def source_lock():
 fixed_inputs()
 regions=[{key:value for key,value in row.items() if key!="text"}|bytes_identity(row["text"].encode("ascii")) for row in REGION_SPECS]
 return dict(schema="heptakernel.linux-string-token-source-lock.v1",repository="gregkh/linux",commit=LINUX_COMMIT,
  files=[row for row in PINS if row.get("repository")=="gregkh/linux"],
  original_functions=["strnchrnul","strsep"],transitive_original_helpers=["strpbrk","strchr"],
  exact_function_regions=regions,compiled_originals=[],compiled_regions=[],qualification_stage="source_only",
  readonly_consumers=["lib/bitmap-str.c","block/partitions/cmdline.c"],
  consumer_functions_executed=False,donors=[row for row in PINS if row.get("repository")!="gregkh/linux"],
  derivation={"HIA":"New bounded implementation; no existing public helper is overwritten or linked.",
   "search_contract":"Existing linux_string_span_v1 full-u64 count, low-byte selector and per-required-read convention.",
   "typed_parser":"Reviewed frozen local string-util-v2 author; full donor retained. operands/parameters/verify_view_origins unchanged; parse_structure only changes maximum call depth 3 to 2.",
   "origin_rule":"Every block view parameter has one entry-view origin, including all loop backedges.",
   "main_gap_inventory":MAIN_REVIEWED},
  original_source_modifications=[],compiler_calls=0,native_calls=0,original_C_calls=0)
def contract(raw):
 info=validate(raw);require(info["variant"]=="correct","Public ABI only binds correct source")
 total={key:sum(row[key] for row in info["functions"]) for key in ("blocks","assignment_operations","terminators","instructions","loads","stores")}
 total["functions"]=len(info["functions"])
 return dict(schema="heptakernel.native-linux-string-token-abi.v1",profile="hepta.hia.program.disjoint.v1",
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=total,result="u64",external_imports=0,
  exports={EXPORTS[0]:dict(parameters=[6,1,1],effects=10),EXPORTS[1]:dict(parameters=[7,6,7],effects=14)},
  arguments={EXPORTS[0]:["root:readbuf","value:u64","count:u64"],
             EXPORTS[1]:["source:mutbuf","delimiters:readbuf","cursor:mutbuf"]},
  register_words={EXPORTS[0]:4,EXPORTS[1]:6},shape_refusal=BAD_SHAPE,null_sentinel=NULL,
  maximum_source_and_delimiter_length=MAX_VIEW,cursor_bytes=8,
  strnchrnul={"selector":"Complete raw u64; comparison uses its low 8 bits.","count":"Complete raw u64, never truncated.",
   "return":"First matching-byte or NUL offset, or count when all count bytes are consumed.",
   "shape_order":"Reject root length above INT64_MAX before any data read, including count=0.",
   "count_zero":"Return 0 without data access after shape admission.",
   "needed_reads":"Before each byte, require index < count and index < actual root length. No unused suffix NUL is required.",
   "readonly_complete_root":True},
  strsep={"cursor_encoding":"Exactly 8 bytes, little-endian source-relative u64 offset; UINT64_MAX denotes NULL.",
   "shape_order":["Check source length, delimiter length and exact cursor size without data access.",
                  "Read all 8 cursor bytes, then classify the complete u64 value.",
                  "For non-NULL cursor require the next source byte to be resident before each read.",
                  "For every nonzero source byte search delimiters from zero, stopping at its first match or first NUL."],
   "null_cursor":"Return UINT64_MAX; no source/delimiter reads and no stores.",
   "empty_token":"A source NUL at the current cursor returns that valid offset and publishes cursor=NULL; delimiter bytes are not read.",
   "empty_delimiter":"A resident delimiter NUL at index 0 never matches a nonzero source byte; return the whole remaining token once its source NUL is reached.",
   "match":"Write one source NUL at the first delimiter match; then publish the match offset plus one in cursor; return the original cursor.",
   "no_match":"After reaching source NUL, leave the complete source unchanged, publish cursor=NULL and return the original cursor.",
   "early_match":"Neither source nor delimiter bytes after the match are required to contain a resident NUL.",
   "one_past_cursor":"Matching the final resident source byte may publish cursor=source_length. A later non-NULL call then refuses its first required source read; it never dereferences one-past.",
   "failure":"Any shape or required-read refusal returns -256 modulo 2^64 and preserves the complete source and cursor.",
   "source_mutation":"At most one source byte, and only after the entire search decision is admitted.",
   "cursor_publication":"Eight little-endian byte stores, after the optional source store. Not an atomic concurrent publication.",
   "delimiter_readonly":True,"leading_consecutive_trailing_delimiters_preserve_empty_tokens":True},
  caller_preconditions=["All declared admitted views are resident for their complete lengths.",
   "Readonly bytes are stable; mutable roots are exclusive.",
   "The three strsep roots are physically disjoint, including its 8-byte cursor state.",
   "No concurrent mutation, MMIO, fault recovery or raw-pointer alias behavior is part of this adapter."],
  source_bounds={"maximum_call_depth":2,"recursive_calls":0,"search_loads":"At most min(count,root_length), with no read at count or at root_length.",
   "separator_loads":"8 cursor reads plus at most the remaining source extent and its product with the delimiter extent.",
   "cursor_helper_shifts":"0,8,16,24,32,40,48,56 only.","shape_refusal_loads":0,"shape_refusal_stores":0,
   "refused_required_read_stores":0,"maximum_source_stores":1,"maximum_cursor_stores":8,
   "termination":"Each source and delimiter loop cursor strictly increases under its checked <=INT64_MAX extent; both cursor-byte loops stop at 8."},
  source_binding={"complete_correct_template":True,"complete_three_declared_variants":True,"typed_CFG_and_call_checks":True,"fixed_view_origins":True},
  qualification_variants=list(VARIANTS[1:]),reference={"repository":"gregkh/linux","commit":LINUX_COMMIT,"lock":str(LOCK.relative_to(ROOT))},
  qualification_stage="source_only",compiler_calls=0,native_calls=0,original_C_calls=0,subject_library_loads=0,guest_calls=0,
  machine_stack_measured=False,unchanged_native_stack_budget=65536,default_runtime_adopted=False,full_linux_acceptance="HOLD")

def structural_controls():
 specs=[
  ("shape-bypass","native_linux_strnchrnul_v1","  branch v2 invalid() loop(root,v3,count,v4)","  jump loop(root,v3,count,v4)",False,None),
  ("count-guard-bypass","native_linux_strnchrnul_v1","  branch v5 bounds(loop_root,loop_value,loop_count,loop_index) finish(loop_index)","  jump bounds(loop_root,loop_value,loop_count,loop_index)",False,None),
  ("cursor-size-changed","native_linux_strsep_v1",'  v4:usize = const() {"value":8}','  v4:usize = const() {"value":9}',False,None),
  ("missing-source-store","native_linux_strsep_v1","  _ = buffer.store(matched_source,v33,v34)",'  v42:u64 = const() {"value":0}',False,None),
  ("view-origin-backedge-conflict","native_linux_strsep_v1","  jump outer(advance_source_source,advance_source_delimiters,advance_source_cursor,advance_source_begin,v32)","  jump outer(advance_source_cursor,advance_source_delimiters,advance_source_cursor,advance_source_begin,v32)",True,"View origin conflict: native_linux_strsep_v1/outer/outer_source"),
  ("duplicate-block-parameter","native_linux_strnchrnul_v1","block loop(loop_root:readbuf,loop_value:u8,loop_count:u64,loop_index:u64)","block loop(loop_root:readbuf,loop_value:u8,loop_count:u64,loop_index:u64,loop_index:u64)",True,"Duplicate parameter"),
  ("constant-overflow","native_linux_strnchrnul_v1",'  v4:u64 = const() {"value":0}','  v4:u64 = const() {"value":18446744073709551616}',True,"Invalid integer constant"),
  ("byte-store-width","native_linux_strsep_v1",'  v34:u8 = const() {"value":0}','  v34:u64 = const() {"value":0}',True,"Invalid mutable byte store"),
  ("undefined-return","native_linux_strnchrnul_v1","  ret(finish_index)","  ret(missing_value)",True,"Invalid return"),
  ("store-effect-missing","string_token_v1_store_cursor","effects(write,trap)","effects(trap)",True,"Invalid mutable byte store"),
  ("duplicate-attribute","native_linux_strsep_v1",'  v4:usize = const() {"value":8}','  v4:usize = const() {"value":8,"value":8}',True,"Duplicate attribute")
 ]
 rows=[]
 for label,name,before,after,typed,expected in specs:
  raw=replace_function(CORRECT,name,before,after).encode("ascii")
  require(raw!=template(),"Negative control did not change source")
  try:(parse_structure if typed else validate)(raw)
  except ValueError as error:
   if expected is not None:require(str(error)==expected,"Wrong structural refusal: "+label+": "+str(error))
   rows.append(dict(label=label,source_sha256=sha(raw),stage="typed-CFG" if typed else "complete-template",refusal=str(error)))
  else:raise ValueError("Structural negative control accepted: "+label)
 return rows
def check():
 fixed_inputs();correct=generate()
 require(SOURCE.read_bytes()==correct,"Generated correct HIA differs")
 require(ABI.read_bytes()==canonical(contract(correct)),"Canonical ABI differs")
 require(LOCK.read_bytes()==canonical(source_lock()),"Canonical Linux source lock differs")
 variants={name:dict(bytes_identity(generate(name)),**validate(generate(name))) for name in VARIANTS}
 controls=structural_controls()
 return dict(schema="heptakernel.linux-string-token-author-check.v1",status="PASS_SOURCE_ONLY",
  source=bytes_identity(correct),variants=variants,structural_refusals=controls,structural_refusal_count=len(controls),
  preserved_fixed_inputs=[{k:row[k] for k in ("local_path","bytes","sha256","git_blob")} for row in PINS],
  compiler_calls=0,native_calls=0,original_C_calls=0,subject_library_loads=0,guest_calls=0,
  maximum_call_depth=2,unchanged_native_stack_budget=65536)
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 action=parser.add_mutually_exclusive_group(required=True)
 action.add_argument("--write",action="store_true");action.add_argument("--check",action="store_true")
 parser.add_argument("--report",type=Path)
 args=parser.parse_args()
 if args.write:
  raw=generate()
  for path,data in ((SOURCE,raw),(ABI,canonical(contract(raw))),(LOCK,canonical(source_lock()))):
   path.parent.mkdir(parents=True,exist_ok=True)
   if path.exists():require(path.read_bytes()==data,"Refuse to overwrite different frozen bytes: "+str(path))
   else:
    with path.open("xb") as stream:stream.write(data)
 report=check()
 if args.report:
  args.report.parent.mkdir(parents=True,exist_ok=True)
  with args.report.open("xb") as stream:stream.write(canonical(report))
 print(json.dumps(dict(status=report["status"],source=report["source"],functions=len(report["variants"]["correct"]["functions"]),
  variants=len(report["variants"]),structural_refusals=report["structural_refusal_count"],compiler_calls=0,native_calls=0),sort_keys=True))
if __name__=="__main__":main()
