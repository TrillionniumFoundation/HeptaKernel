#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Author bounded legacy Linux in_aton conversion."""
from __future__ import annotations
import argparse,ast,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_in_aton_v1.hepta"
ABI=ROOT/"compatibility/native-linux-in-aton-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-in-aton-v1-linux-source-lock.json"
MASK64=(1<<64)-1
MAX_VIEW=(1<<63)-1
HIA_BAD_SHAPE=(-256)&MASK64
IDENTIFIER=r"[A-Za-z_][A-Za-z0-9_]*"
PINS=[{'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'upstream_path': 'net/core/utils.c', 'local_path': 'tests/linux_reference/in_aton_v1_locked/net/core/utils.c', 'bytes': 11960, 'sha256': 'f837dc42a7cf1dd4c222f0a3a872dda41de8f9761f76406bec6fce2a8695e73d', 'git_blob': 'dd86913988f4db771269a12b4dfc1278568e7a24'}, {'repository': 'gregkh/linux', 'commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d', 'upstream_path': 'include/linux/inet.h', 'local_path': 'tests/linux_reference/in_aton_v1_locked/include/linux/inet.h', 'bytes': 2708, 'sha256': 'b55afc51640e7dc403ef205c803fb0215c181257169debc3d844a79a249c095a', 'git_blob': '9158772f355972d8c112962c39c6749796251ae1'}, {'repository': 'TrillionniumFoundation/HeptaKernel', 'commit': '724cabd0fac82ddce130a59295d044612ff9389b', 'upstream_path': 'tools/author_linux_string_token_v1.py', 'local_path': 'tests/fixtures/linux_in_aton_v1/typed-author-parent.py.txt', 'role': 'unchanged-typed-CFG-and-view-origin-parser', 'bytes': 39082, 'sha256': 'e3d8e68011cd7eabd3cc01fe323537fc870784710ad52e6ed4b6054c22d5b620', 'git_blob': '494fac324db74cdeea43c5ad09a979f1961add57'}, {'repository': 'TrillionniumFoundation/HeptaKernel', 'commit': '1eb1c6783de4d11e9b36ad4ed654dc8b4b861f20', 'upstream_path': 'tests/linux_in4_pton_v1_source_eval.py', 'local_path': 'tests/fixtures/linux_in_aton_v1/source-interpreter-parent.py.txt', 'role': 'unchanged-source-interpreter-components', 'bytes': 11841, 'sha256': 'eb62da73d4449e3671c55c4aa28754453aab61daf94735e5b64ee915360201c6', 'git_blob': '12077eac854ec5cbda3e698d9fed0f9d6d7acee6'}, {"repository":"TrillionniumFoundation/Hepta","commit":"f33d8da316de8fdf27b504371f1a5310997ff548","upstream_path":"tools/hia_selfhost_effects.py","local_path":"tests/fixtures/linux_in_aton_v1/checked-shift-effects-parent.py.txt","role":"inert fixed compiler operation-effect contract; AST literals only","bytes":13948,"sha256":"7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf","git_blob":"63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"}]
EXPORTS=['native_linux_in_aton_v1']
SIGNATURES={'native_linux_in_aton_v1': ['readbuf'], 'in_aton_v1_byteorder': ['u64']}
EFFECTS={'native_linux_in_aton_v1': ['read', 'trap'], 'in_aton_v1_byteorder': ['trap']}
CHANGES={'newline-not-separator': {'function': 'native_linux_in_aton_v1', 'before': '  v19:u64 = const() {"value":10}', 'after': '  v19:u64 = const() {"value":13}'}, 'truncate-group-to-octet': {'function': 'native_linux_in_aton_v1', 'before': '  v39:u64 = const() {"value":4294967295}', 'after': '  v39:u64 = const() {"value":255}'}, 'unsigned-plain-char': {'function': 'native_linux_in_aton_v1', 'before': '  v27:u64 = const() {"value":256}', 'after': '  v27:u64 = const() {"value":0}'}}
STRUCTURAL_EDITS=[{'label': 'shape-bypass', 'function': 'native_linux_in_aton_v1', 'before': '  branch v2 invalid() initialize(source)', 'after': '  jump initialize(source)', 'typed': False}, {'label': 'required-read-bypass', 'function': 'native_linux_in_aton_v1', 'before': '  branch v13 load(bounds_source,bounds_position,bounds_group,bounds_packed,bounds_value) invalid()', 'after': '  jump load(bounds_source,bounds_position,bounds_group,bounds_packed,bounds_value)', 'typed': False}, {'label': 'constant-overflow', 'function': 'native_linux_in_aton_v1', 'before': '  v1:usize = const() {"value":9223372036854775807}', 'after': '  v1:usize = const() {"value":18446744073709551616}', 'typed': True}, {'label': 'duplicate-attribute', 'function': 'native_linux_in_aton_v1', 'before': '  v1:usize = const() {"value":9223372036854775807}', 'after': '  v1:usize = const() {"value":9223372036854775807,"value":1}', 'typed': True}, {'label': 'missing-read-effect', 'function': 'native_linux_in_aton_v1', 'before': 'effects(read,trap)', 'after': 'effects(trap)', 'typed': True}, {'label': 'undefined-return', 'function': 'in_aton_v1_byteorder', 'before': '  ret(finish_result)', 'after': '  ret(missing_value)', 'typed': True}]
STRUCTURAL_EDITS.append({"label":"checked-shift-missing-trap","function":"in_aton_v1_byteorder","before":"effects(trap)","after":"effects()","typed":False,"effect_check":True,"expected_source_sha256":"c08fa35d4b07002e675f96bd85f50c93abef4c159a85096ec9aaf8cab5aec35a","expected_failure":"Checked shift requires trap effect: in_aton_v1_byteorder/byte/v6/int.shl.checked"})
VARIANTS=('correct',*CHANGES)
CORRECT='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_in_aton_v1)\nfn native_linux_in_aton_v1(source:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(source:readbuf)\n  v0:usize = buffer.len(source)\n  v1:usize = const() {"value":9223372036854775807}\n  v2:bool = compare.gt(v0,v1)\n  branch v2 invalid() initialize(source)\nblock initialize(initialize_source:readbuf)\n  v3:u64 = const() {"value":0}\n  jump outer(initialize_source,v3,v3,v3)\nblock outer(outer_source:readbuf,outer_position:u64,outer_group:u64,outer_packed:u64)\n  v4:u64 = const() {"value":4}\n  v5:bool = compare.lt(outer_group,v4)\n  branch v5 begin(outer_source,outer_position,outer_group,outer_packed) finish(outer_packed)\nblock begin(begin_source:readbuf,begin_position:u64,begin_group:u64,begin_packed:u64)\n  v6:u64 = const() {"value":8}\n  v7:u64 = int.shl.checked(begin_packed,v6)\n  v8:u64 = const() {"value":4294967295}\n  v9:u64 = bit.and(v7,v8)\n  v10:u64 = const() {"value":0}\n  jump bounds(begin_source,begin_position,begin_group,v9,v10)\nblock bounds(bounds_source:readbuf,bounds_position:u64,bounds_group:u64,bounds_packed:u64,bounds_value:u64)\n  v11:usize = buffer.len(bounds_source)\n  v12:u64 = int.cast(v11) {"mode":"wrap"}\n  v13:bool = compare.lt(bounds_position,v12)\n  branch v13 load(bounds_source,bounds_position,bounds_group,bounds_packed,bounds_value) invalid()\nblock load(load_source:readbuf,load_position:u64,load_group:u64,load_packed:u64,load_value:u64)\n  v14:usize = int.cast(load_position) {"mode":"wrap"}\n  v15:u8 = buffer.load(load_source,v14)\n  v16:u64 = int.cast(v15) {"mode":"wrap"}\n  v17:u64 = const() {"value":0}\n  v18:u64 = const() {"value":46}\n  v19:u64 = const() {"value":10}\n  v20:bool = compare.eq(v16,v17)\n  v21:bool = compare.eq(v16,v18)\n  v22:bool = compare.eq(v16,v19)\n  v23:bool = bool.or(v20,v21)\n  v24:bool = bool.or(v23,v22)\n  branch v24 boundary(load_source,load_position,load_group,load_packed,load_value,v16) digit(load_source,load_position,load_group,load_packed,load_value,v16)\nblock digit(digit_source:readbuf,digit_position:u64,digit_group:u64,digit_packed:u64,digit_value:u64,digit_byte:u64)\n  v25:u64 = const() {"value":128}\n  v26:bool = compare.ge(digit_byte,v25)\n  v27:u64 = const() {"value":256}\n  v28:u64 = int.sub.wrap(digit_byte,v27)\n  v29:u64 = select(v26,v28,digit_byte)\n  v30:u64 = const() {"value":48}\n  v31:u64 = int.sub.wrap(v29,v30)\n  v32:u64 = const() {"value":10}\n  v33:u64 = int.mul.wrap(digit_value,v32)\n  v34:u64 = int.add.wrap(v33,v31)\n  v35:u64 = const() {"value":4294967295}\n  v36:u64 = bit.and(v34,v35)\n  v37:u64 = const() {"value":1}\n  v38:u64 = int.add.wrap(digit_position,v37)\n  jump bounds(digit_source,v38,digit_group,digit_packed,v36)\nblock boundary(boundary_source:readbuf,boundary_position:u64,boundary_group:u64,boundary_packed:u64,boundary_value:u64,boundary_byte:u64)\n  v39:u64 = const() {"value":4294967295}\n  v40:u64 = bit.and(boundary_value,v39)\n  v41:u64 = bit.or(boundary_packed,v40)\n  v42:u64 = const() {"value":0}\n  v43:bool = compare.eq(boundary_byte,v42)\n  v44:u64 = const() {"value":1}\n  v45:u64 = int.add.wrap(boundary_position,v44)\n  v46:u64 = select(v43,boundary_position,v45)\n  v47:u64 = int.add.wrap(boundary_group,v44)\n  jump outer(boundary_source,v46,v47,v41)\nblock finish(finish_packed:u64)\n  v48:u64 = call(finish_packed) {"function":"in_aton_v1_byteorder"}\n  ret(v48)\nblock invalid()\n  v49:u64 = const() {"value":18446744073709551360}\n  ret(v49)\nend\nfn in_aton_v1_byteorder(word:u64) -> (u64) effects(trap) entry(start)\nblock start(word:u64)\n  v0:u64 = const() {"value":0}\n  jump loop(word,v0,v0)\nblock loop(loop_word:u64,loop_index:u64,loop_result:u64)\n  v1:u64 = const() {"value":4}\n  v2:bool = compare.lt(loop_index,v1)\n  branch v2 byte(loop_word,loop_index,loop_result) finish(loop_result)\nblock byte(byte_word:u64,byte_index:u64,byte_result:u64)\n  v3:u64 = const() {"value":255}\n  v4:u64 = bit.and(byte_word,v3)\n  v5:u64 = const() {"value":8}\n  v6:u64 = int.shl.checked(byte_result,v5)\n  v7:u64 = bit.or(v6,v4)\n  v8:u64 = int.shr.checked(byte_word,v5)\n  v9:u64 = const() {"value":1}\n  v10:u64 = int.add.wrap(byte_index,v9)\n  jump loop(v8,v10,v7)\nblock finish(finish_result:u64)\n  ret(finish_result)\nend\n'

def require(condition,message):
 if not condition:raise ValueError(message)


def sha(raw):return hashlib.sha256(raw).hexdigest()


def git_blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()


def bytes_identity(raw):
 return dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))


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


def verify_checked_shift_effects(raw):
 """Additional opcode-effect pass; the frozen typed donor parser is unchanged."""
 require(type(raw) is bytes,"Exact source bytes required for effect checking")
 function=None;block=None;declared=[];checked=[]
 for line in raw.decode("ascii").splitlines():
  header=re.fullmatch("fn ("+IDENTIFIER+r")\([^()]*\) -> \(u64\) effects\(([^()]*)\) entry\(start\)",line)
  if header:
   function,effects=header.groups();declared=effects.split(",") if effects else []
   block=None;continue
  if line=="end":function=None;block=None;declared=[];continue
  label=re.fullmatch("block ("+IDENTIFIER+r")\([^()]*\)",line)
  if label:block=label.group(1);continue
  operation=re.fullmatch(r"  ("+IDENTIFIER+r"):(u64|usize|u8|bool) = (int\.shl\.checked|int\.shr\.checked)\(([^()]*)\)(?: (\{.*\}))?",line)
  if operation:
   name,kind,opcode,args,attrs=operation.groups()
   require(function is not None and block is not None,"Checked shift outside a function/block")
   require("trap" in declared,"Checked shift requires trap effect: "+function+"/"+block+"/"+name+"/"+opcode)
   checked.append(dict(function=function,block=block,ssa=name,opcode=opcode,
                       required_effect="trap",required_mask=8,declared_effects=list(declared)))
 return dict(checked_shift_count=len(checked),instructions=checked,
             constant_arguments_do_not_waive_effect=True,
             scope="Additional per-function checked-shift effect declarations; full typed/CFG validation remains mandatory.")


def validate(raw):
 require(type(raw) is bytes,"Exact source bytes required")
 choices={template(variant):variant for variant in VARIANTS}
 require(len(choices)==4 and raw in choices,"Source differs from all four complete declared templates")
 shift_effects=verify_checked_shift_effects(raw)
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
             checked_shift_effects=shift_effects,
             all_CFG_instructions_and_edges_bound=True,external_imports=0,maximum_call_depth=2,
             general_unrestricted_HIA_verifier=False)


def generate(variant="correct"):
 fixed_inputs();raw=template(variant);validate(raw);return raw


def canonical(value):
 return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True)+"\n").encode("ascii")



def fixed_inputs():
 for pin in PINS:
  raw=(ROOT/pin["local_path"]).read_bytes()
  require(bytes_identity(raw)=={key:pin[key] for key in ("bytes","sha256","git_blob")},"Fixed source changed: "+pin["local_path"])
 donor=(ROOT/"tests/fixtures/linux_in_aton_v1/typed-author-parent.py.txt").read_text()
 def functions(text):
  lines=text.splitlines(keepends=True)
  return {node.name:"".join(lines[node.lineno-1:node.end_lineno]) for node in ast.parse(text).body if isinstance(node,ast.FunctionDef)}
 old,new=functions(donor),functions(Path(__file__).read_text())
 for name in ("operands","parameters","verify_view_origins","parse_structure"):
  require(old[name]==new[name],"Unchanged typed parser differs: "+name)
 effects_raw=(ROOT/"tests/fixtures/linux_in_aton_v1/checked-shift-effects-parent.py.txt").read_bytes()
 effects_tree=ast.parse(effects_raw.decode("utf-8"))
 effect_literals={}
 for node in effects_tree.body:
  if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and node.targets[0].id in ("EFFECT_BITS","OPERATION_EFFECTS"):
   effect_literals[node.targets[0].id]=ast.literal_eval(node.value)
 require(effect_literals["EFFECT_BITS"]["trap"]==8 and
         all(effect_literals["OPERATION_EFFECTS"][op]==8 for op in ("int.shl.checked","int.shr.checked")),
         "Fixed compiler checked-shift effect literals differ")
 return PINS

def source_lock():
 fixed_inputs()
 raw=(ROOT/"tests/linux_reference/in_aton_v1_locked/net/core/utils.c").read_bytes()
 needle=b"__be32 in_aton(const char *str)\n";start=raw.find(needle)
 require(start>=0 and raw.find(needle,start+1)<0,"Original in_aton signature not unique")
 begin=raw.index(b"{",start);depth=0;end=None
 for i in range(begin,len(raw)):
  if raw[i]==123:depth+=1
  elif raw[i]==125:
   depth-=1
   if depth==0:end=i+1;break
 require(end is not None and raw[end:end+1]==b"\n","Original function boundary differs")
 end+=1
 declaration=b"extern __be32 in_aton(const char *str);\n"
 header=(ROOT/"tests/linux_reference/in_aton_v1_locked/include/linux/inet.h").read_bytes()
 require(header.count(declaration)==1,"Public declaration changed")
 return dict(schema="heptakernel.linux-in-aton-source-lock.v1",repository="gregkh/linux",
  commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",files=[p for p in PINS if p["repository"]=="gregkh/linux"],
  donors=[p for p in PINS if p["repository"]!="gregkh/linux"],
  exact_function_region=dict(upstream_path="net/core/utils.c",signature=needle.decode().rstrip(),byte_offset=start,**bytes_identity(raw[start:end])),
  exact_public_declaration=dict(upstream_path="include/linux/inet.h",byte_offset=header.index(declaration),**bytes_identity(declaration)),
  original_C_text_modified=False,compiled_originals=[],compiled_regions=[],qualification_stage="source_only",
  htonl_contract="32-bit byte reversal for the fixed little-endian target. Original byteorder include closure and actual C execution remain pending.",
  compiler_calls=0,native_calls=0,original_C_calls=0,
  parser_derivation="operands, parameters, verify_view_origins and parse_structure are byte-identical to the retained string-token author. R2 adds a separate checked-shift effect pass before typed parsing; it does not alter the donor parser.",
  checked_shift_effect_derivation=dict(local_path="tests/fixtures/linux_in_aton_v1/checked-shift-effects-parent.py.txt",
   required_mask=8,required_effect="trap",operations=["int.shl.checked","int.shr.checked"],
   constant_arguments_do_not_waive_declaration=True,original_module_executed=False))

def contract(raw):
 info=validate(raw);require(info["variant"]=="correct","ABI requires correct source")
 counts={key:sum(row[key] for row in info["functions"]) for key in ("blocks","assignment_operations","terminators","instructions","loads","stores")}
 counts["functions"]=len(info["functions"])
 return dict(schema="heptakernel.native-linux-in-aton-abi.v1",profile="hepta.hia.program.disjoint.v1",
  source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(raw),source_counts=counts,
  exports={EXPORTS[0]:dict(parameters=[6],effects=10)},register_words={EXPORTS[0]:2},
  arguments=["source:readbuf"],result_type="u64",
  returns={"admitted":"Zero-extended 32-bit in_aton value on the fixed little-endian target.","bounded_refusal":HIA_BAD_SHAPE},
  maximum_source_length=MAX_VIEW,
  source_semantics={"groups":4,"separators":["dot byte 46","newline byte 10"],
   "NUL":"Terminates the current group and supplies zero remaining groups without advancing the cursor.",
   "empty_groups":"Consecutive separators and an initial separator contribute zero.",
   "byte_arithmetic":"Signed plain-char promotion minus ASCII 48; every nonseparator non-NUL byte participates, including nondigits and high-bit bytes.",
   "accumulator":"Each decimal multiply/add wraps modulo 2^32. Group values are ORed into the shifted word without truncation to an octet.",
   "overflow":"High bits of a group may overlap earlier octets; left shifts and final word are reduced modulo 2^32.",
   "fourth_separator":"Ends the fourth group without requiring any further source byte.",
   "unused_suffix":"Not scanned and need not contain NUL.",
   "byte_order":"Explicit reversal of the final 32-bit word, equivalent to htonl for the fixed little-endian host contract."},
  admission_order=["Reject source extent above INT64_MAX before data access.","Require each source byte before its load; an unavailable required byte returns bounded refusal.","Return after four groups, with no read beyond a fourth separator."],
  caller_preconditions=["The complete admitted extent is resident and stable.","No concurrent mutation, MMIO or fault recovery is represented."],
  source_bounds={"maximum_call_depth":2,"recursive_calls":0,"source_stores":0,
   "maximum_source_loads":"At most source_length + 3; a resident NUL may be inspected again while padding the remaining groups.",
   "shape_refusal_loads":0,"byte_order_helper_iterations":4,
   "termination":"Each non-NUL scan advances a checked position; each separator or NUL completes one of four groups."},
  qualification_variants=list(VARIANTS[1:]),qualification_stage="source_only",
  compiler_calls=0,native_calls=0,original_C_calls=0,subject_library_loads=0,guest_calls=0,
  machine_stack_measured=False,unchanged_native_stack_budget=65536,default_runtime_adopted=False,full_linux_acceptance="HOLD")

def structural_controls():
 rows=[]
 for spec in STRUCTURAL_EDITS:
  raw=replace_function(CORRECT,spec["function"],spec["before"],spec["after"]).encode()
  require(raw!=template(),"Control did not change source")
  if spec.get("effect_check"):
   require(sha(raw)==spec["expected_source_sha256"],"Effect control is not the exact original failed source")
   checker=verify_checked_shift_effects;stage="checked-shift-effects"
  else:
   checker=parse_structure if spec["typed"] else validate
   stage="typed-CFG" if spec["typed"] else "complete-template"
  try:checker(raw)
  except ValueError as error:
   if spec.get("effect_check"):require(str(error)==spec["expected_failure"],"Effect control rejected for the wrong reason")
   rows.append(dict(label=spec["label"],stage=stage,refusal=str(error),source_sha256=sha(raw)))
  else:raise ValueError("Structural control accepted: "+spec["label"])
 return rows

def check():
 fixed_inputs();raw=generate()
 require(SOURCE.read_bytes()==raw,"Frozen correct source differs")
 require(ABI.read_bytes()==canonical(contract(raw)),"ABI differs")
 require(LOCK.read_bytes()==canonical(source_lock()),"Source lock differs")
 variants={name:dict(bytes_identity(generate(name)),**validate(generate(name))) for name in VARIANTS}
 controls=structural_controls()
 return dict(schema="heptakernel.linux-in-aton-author-check.v1",status="PASS_SOURCE_ONLY",
  source=bytes_identity(raw),variants=variants,structural_refusals=controls,structural_refusal_count=len(controls),
  fixed_inputs=PINS,compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0,maximum_call_depth=2)
def main():
 p=argparse.ArgumentParser(description=__doc__);g=p.add_mutually_exclusive_group(required=True)
 g.add_argument("--write",action="store_true");g.add_argument("--check",action="store_true");p.add_argument("--report",type=Path)
 args=p.parse_args()
 if args.write:
  raw=generate()
  for path,data in ((SOURCE,raw),(ABI,canonical(contract(raw))),(LOCK,canonical(source_lock()))):
   path.parent.mkdir(parents=True,exist_ok=True)
   if path.exists():require(path.read_bytes()==data,"Refuse to overwrite different frozen bytes")
   else:
    with path.open("xb") as stream:stream.write(data)
 report=check()
 if args.report:
  args.report.parent.mkdir(parents=True,exist_ok=True)
  with args.report.open("xb") as stream:stream.write(canonical(report))
 print(json.dumps({"status":report["status"],"source":report["source"],"variants":len(report["variants"]),"structural_refusals":len(report["structural_refusals"]),"compiler_calls":0,"native_calls":0},sort_keys=True))
if __name__=="__main__":main()
