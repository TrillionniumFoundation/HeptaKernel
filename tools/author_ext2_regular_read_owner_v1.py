#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an ordinary typed regular-file read/pread transaction."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_ext2_regular_fd_seek_owner_v1 as parent
from author_ext2_dir_fd_owner import HIA
SOURCE_REL="src/ext2_regular_read_owner_v1.hepta"
ABI_REL="compatibility/native-ext2-regular-read-owner-v1-abi.json"
AUTHOR_REL="tools/author_ext2_regular_read_owner_v1.py"
TEST_REL="tests/test_author_ext2_regular_read_owner_v1.py"
REFERENCE_REL="tests/ext2_regular_read_owner_v1_reference.py"
CASES_REL="tests/ext2_regular_read_owner_v1_cases.py"
DOC_REL="docs/native-ext2-regular-read-owner-v1.md"
OWNER="src/ext2_regular_fd_seek_owner_v1.hepta"
READER="src/ext2_readonly.hepta"
EXPORT="native_ext2_regular_read_owner_v1"
MASK=(1<<64)-1
PINS={
 OWNER:dict(bytes=243836,sha256="4c77c5aa56652cb1a5611ed6b60e9b3218b953147a718ad336d9a8796c4d6b30",git_blob="bfe0c7797fb440b5212f2ab77079d80eb6de7d46"),
 READER:dict(bytes=57666,sha256="e2adb7b5079ab0aff9922b276f9522b72a20f57a5858c96a64fad6ad29fc7bf6",git_blob="5d4f9c9d7b7cf5ce162424db2c2ac719a597af76"),
 "tools/author_ext2_regular_fd_seek_owner_v1.py":dict(bytes=18570,sha256="072079040c05fb08529fcb756492e7fed2754f60edaa4fe5eb4edd034f0c8229",git_blob="ad1586cb3515d2d95f9136b60d5bd45942ac6186"),
 "compatibility/native-ext2-regular-fd-seek-owner-v1-abi.json":dict(bytes=35270,sha256="be688ef3a0a9fcb013328013e8ee621e10d74603fa690e404391dfc0e56844d8",git_blob="48cfa8cbbce75727d2f4cec0edc13211be80c9fa"),
}
SEEDS=("dfo_shape","dfo_bound","dfo_lookup","dfo_commit_cursor",
 "dfstat1_ext2_super_validate","dfstat1_ext2_inode_get","dfstat1_ext2_file_size","dfo_op_state_at")
MAPPING=("block_get","map_block","read_preflight","read_copy")
RENAMES={name:"dfstat1_ext2_"+name for name in ("r16","r32","div32","block_size","inode_size","super_validate","inode_get","file_size")}
RENAMES.update({name:"rread1_ext2_"+name for name in MAPPING})
identity,require,functions=parent.identity,parent.require,parent.functions
def read_inputs(root=ROOT):
 inputs={name:(Path(root)/name).read_bytes() for name in PINS}
 for name,want in PINS.items():require(identity(inputs[name])==want,"Pinned read ancestor differs: "+name)
 return inputs
def helper_closure(source):
 fs=functions(source);seen=set()
 def visit(name):
  require(name in fs,"Unknown private helper: "+name)
  if name in seen:return
  seen.add(name)
  for target in re.findall(r'"function":"([^"]+)"',fs[name]):visit(target)
 for name in SEEDS:visit(name)
 require(len(seen)==29,"Private helper inventory differs")
 return {name:body for name,body in fs.items() if name in seen}
def mapped_helper(body):
 for name,new in RENAMES.items():
  body=body.replace("fn "+name+"(","fn "+new+"(").replace('{"function":"'+name+'"}','{"function":"'+new+'"}')
 return body
def entry_function():
 h=HIA()
 image,context,output=h.function(EXPORT,"image:readbuf,context:mutbuf,output:mutbuf")
 h.branch(h.call("dfo_shape",[context,output],"bool"),"bound",[image,context,output],"invalid",[])
 image,context,output=h.block("bound","image:readbuf,context:mutbuf,output:mutbuf")
 h.branch(h.call("dfo_bound",[context],"bool"),"number",[image,context,output],"bad",[])
 image,context,output=h.block("number","image:readbuf,context:mutbuf,output:mutbuf")
 number=h.read(context,0)
 known=h.calc("bool.or",[h.equal(number,0),h.equal(number,17)],"bool")
 h.branch(known,"offset_sign",[image,context,output,number],"nosys",[])
 image,context,output,number=h.block("offset_sign","image:readbuf,context:mutbuf,output:mutbuf,number:u64")
 offset=h.read(context,48)
 nonnegative=h.calc("compare.lt",[offset,h.const(1<<63)],"bool")
 ordinary=h.equal(number,0)
 h.branch(h.calc("bool.or",[ordinary,nonnegative],"bool"),"lookup",[image,context,output,number],"invalid",[])
 image,context,output,number=h.block("lookup","image:readbuf,context:mutbuf,output:mutbuf,number:u64")
 descriptor=h.read(context,24);index=h.call("dfo_lookup",[context,descriptor])
 h.branch(h.calc("compare.lt",[index,h.const(8)],"bool"),"kind",[image,context,output,number,index],"badfd",[])
 image,context,output,number,index=h.block("kind","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64")
 row=h.add(h.calc("int.mul.wrap",[index,h.const(64)]),192);kind=h.read(context,row)
 h.branch(h.equal(kind,3),"count",[image,context,output,number,index],"other_kind",[kind])
 kind,=h.block("other_kind","kind:u64")
 h.branch(h.equal(kind,2),"isdir",[],"unsupported",[])
 image,context,output,number,index=h.block("count","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64")
 count=h.read(context,40)
 h.branch(h.calc("compare.le",[count,h.const(4096)],"bool"),"range",[image,context,output,number,index,count],"invalid",[])
 image,context,output,number,index,count=h.block("range","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64,count:u64")
 cursor=h.read(context,h.add(h.calc("int.mul.wrap",[index,h.const(48)]),1104))
 positional=h.read(context,48)
 position=h.calc("select",[h.equal(number,0),cursor,positional])
 end=h.calc("int.add.wrap",[position,count])
 valid=h.all(h.calc("compare.ge",[end,position],"bool"),h.calc("compare.lt",[end,h.const(1<<63)],"bool"))
 h.branch(valid,"amount",[image,context,output,number,index,position,count],"invalid",[])
 image,context,output,number,index,position,count=h.block("amount","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64,position:u64,count:u64")
 row=h.add(h.calc("int.mul.wrap",[index,h.const(64)]),192)
 size=h.read(context,h.add(row,32))
 done=h.calc("bool.or",[h.equal(count,0),h.calc("compare.ge",[position,size],"bool")],"bool")
 h.branch(done,"empty",[],"metadata",[image,context,output,number,index,position,count,size])
 image,context,output,number,index,position,count,size=h.block("metadata","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64,position:u64,count:u64,size:u64")
 remaining=h.calc("int.sub.wrap",[size,position])
 take=h.calc("select",[h.calc("compare.lt",[count,remaining],"bool"),count,remaining])
 code=h.call("dfstat1_ext2_super_validate",[image])
 h.branch(h.calc("compare.lt",[code,h.const(1<<63)],"bool"),"inode",[image,context,output,number,index,position,take],"error",[code])
 image,context,output,number,index,position,take=h.block("inode","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64,position:u64,take:u64")
 row=h.add(h.calc("int.mul.wrap",[index,h.const(64)]),192)
 inode=h.read(context,h.add(row,24))
 at=h.call("dfstat1_ext2_inode_get",[image,inode])
 h.branch(h.calc("compare.lt",[at,h.const(1<<63)],"bool"),"inode_kind",[image,context,output,number,index,position,take,at],"error",[at])
 image,context,output,number,index,position,take,at=h.block("inode_kind","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64,position:u64,take:u64,at:u64")
 mode=h.call("dfstat1_ext2_r16",[image,at]);kind=h.calc("bit.and",[mode,h.const(0xf000)])
 h.branch(h.equal(kind,0x8000),"inode_size",[image,context,output,number,index,position,take,at],"bad",[])
 image,context,output,number,index,position,take,at=h.block("inode_size","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64,position:u64,take:u64,at:u64")
 size=h.call("dfstat1_ext2_file_size",[image,at])
 bound=h.read(context,h.add(h.calc("int.mul.wrap",[index,h.const(64)]),224))
 h.branch(h.equal(size,bound),"preflight",[image,context,output,number,index,position,take,at],"bad",[])
 image,context,output,number,index,position,take,at=h.block("preflight","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64,position:u64,take:u64,at:u64")
 code=h.call("rread1_ext2_read_preflight",[image,at,position,take])
 h.branch(h.calc("compare.lt",[code,h.const(1<<63)],"bool"),"publication",[image,context,output,number,index,position,take,at],"error",[code])
 image,context,output,number,index,position,take,at=h.block("publication","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64,position:u64,take:u64,at:u64")
 h.branch(h.equal(number,0),"generation",[image,context,output,number,index,position,take,at],"copy",[image,context,output,number,index,position,take,at])
 image,context,output,number,index,position,take,at=h.block("generation","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64,position:u64,take:u64,at:u64")
 generation=h.read(context,h.add(h.calc("int.mul.wrap",[index,h.const(48)]),1088))
 h.branch(h.equal(generation,MASK),"overflow",[],"copy",[image,context,output,number,index,position,take,at])
 image,context,output,number,index,position,take,at=h.block("copy","image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64,position:u64,take:u64,at:u64")
 copied=h.call("rread1_ext2_read_copy",[image,output,at,position,take])
 h.branch(h.equal(number,0),"commit",[context,index,position,copied],"finish",[copied])
 context,index,position,copied=h.block("commit","context:mutbuf,index:u64,position:u64,copied:u64")
 next_position=h.calc("int.add.wrap",[position,copied])
 committed=h.call("dfo_commit_cursor",[context,index,next_position])
 h.ret(copied)
 copied,=h.block("finish","copied:u64");h.ret(copied)
 h.block("empty");h.ret(h.const(0))
 code,=h.block("error","code:u64");h.ret(code)
 for label,errno in (("invalid",-22),("bad",-5),("nosys",-38),("badfd",-9),("isdir",-21),("unsupported",-95),("overflow",-75)):
  h.error(label,errno)
 h.end()
 return "\n".join(h.lines)+"\n"
def validate_inputs(inputs):
 require(set(inputs)==set(PINS),"Read ancestor inventory differs")
 for name,want in PINS.items():require(identity(inputs[name])==want,"Read ancestor identity differs: "+name)
def derive_source(inputs):
 validate_inputs(inputs)
 owner=functions(inputs[OWNER].decode());reader=functions(inputs[READER].decode())
 require(len(owner)==128 and len(reader)==19,"Ancestor function count differs")
 helpers=helper_closure(inputs[OWNER].decode())
 for name in RENAMES:
  if name not in MAPPING:
   require(mapped_helper(reader[name])==owner[RENAMES[name]],"Shared metadata function differs: "+name)
 header="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+EXPORT+")\n"
 source=header+entry_function()+"".join(helpers.values())+"".join(mapped_helper(reader[name]) for name in MAPPING)
 actual=functions(source)
 require(len(actual)==34 and set(actual)=={EXPORT}|set(helpers)|{RENAMES[name] for name in MAPPING},"Read candidate inventory differs")
 for name,body in helpers.items():require(actual[name]==body,"Copied private helper differs")
 for name in MAPPING:
  body=actual[RENAMES[name]]
  for old,new in reversed(tuple(RENAMES.items())):
   body=body.replace("fn "+new+"(","fn "+old+"(").replace('{"function":"'+new+'"}','{"function":"'+old+'"}')
  require(body==reader[name],"Complete mapper inverse differs: "+name)
 calls={name for body in actual.values() for name in re.findall(r'"function":"([^"]+)"',body)}
 require(calls<=set(actual),"Unexpected external call")
 parent.module_capacity(source)
 return source.encode()
def abi_document(inputs):
 source=derive_source(inputs);owner=functions(inputs[OWNER].decode());reader=functions(inputs[READER].decode())
 helpers=helper_closure(inputs[OWNER].decode())
 return {
  "schema":"heptakernel.native-ext2-regular-read-owner-v1-abi.v1",
  "profile":"hepta.hia.program.disjoint.v1","source":{"path":SOURCE_REL,**identity(source)},
  "exports":[EXPORT],"imports":[],"parameters":["image:readbuf","context:mutbuf","output:mutbuf"],
  "parameter_codes":[6,7,7],"result":1,"effects":14,"register_words":6,"contract":1,
  "roots":{"context_bytes":1336192,"output_bytes":4096,"image":"same immutable complete ext2 image for the binding lifetime"},
  "request":{"syscall_u64":0,"fd_low32":24,"opaque_user_argument_untouched":32,"count_u64":40,"pread_signed_offset_u64":48},
  "operations":{"0":"read with shared OFD cursor","17":"pread64 with independent position and unchanged full context"},
  "maximum_request_bytes":4096,"maximum_signed_position":(1<<63)-1,
  "ordinary_payload_capacity":parent.module_capacity(source.decode()),
  "derived_from":{"owner":{"path":OWNER,**PINS[OWNER]},"reader":{"path":READER,**PINS[READER]},
   "owner_source_commit":"1fd77c93a5f3ecce4b19bc696bec2f17e6b1c502","functions":34,
   "complete_unchanged_owner_functions":{name:identity(body.encode()) for name,body in helpers.items()},
   "complete_mapper_function_renaming_inverse":{name:{"new_name":RENAMES[name],**identity(reader[name].encode())} for name in MAPPING},
   "all_original_module_files_unchanged":True,"public_entry_functions_added":[EXPORT]},
  "order":[
   "Original exact shape and complete regular owner bound guard.",
   "Only full-width operation 0 or 17; all others ENOSYS.",
   "Negative pread offset is EINVAL before descriptor lookup.",
   "Original low32 descriptor lookup; nonregular kind2 EISDIR, kind1 EOPNOTSUPP.",
   "Full-width count must be at most4096; requested position plus count must remain a signed nonnegative position.",
   "Zero count and EOF return zero without image access or any root mutation.",
   "Original metadata admission and exact regular bound size before full mapping preflight.",
   "For read only, terminal generation is EOVERFLOW after preflight and before any output store.",
   "Copy exactly min(count,EOF-position), then read alone commits one shared cursor/generation transition."],
  "mapping":{"levels":["direct","single","double","triple"],"allocated_pointer_admission":True,
   "sparse_zero_subtrees":True,"complete_range_preflight_before_output":True,
   "raw_ext2_tree_profile":"Existing admitted reader profile; above-filesystem-limit synthetic images do not establish mounted Linux inode equivalence."},
  "mutation":{"refusal":"All complete roots unchanged.",
   "pread_success":"Only output prefix of returned byte count; whole context and image unchanged.",
   "read_success":"Same output prefix plus canonical target OFD generation/cursor, typed generation and their mirror bytes; request and all other state unchanged.",
   "zero_or_eof":"Every complete root unchanged, even at terminal generation."},
  "preconditions":["Disjoint live ordinary roots.","One exclusive context owner throughout the call.",
   "The complete admitted image is immutable for the typed binding lifetime.",
   "Preflight and copying observe that same image.","Output is a supplied ordinary buffer; argument32 is not dereferenced."],
  "integration":{"dispatcher_connected":False,"fresh_compilation_qualified":False,
   "native_calls":0,"new_guests":0,"default_runtime_adopted":False,
   "full_linux_acceptance":"HOLD","source_only":True},
 }
def abi_bytes(inputs):
 return (json.dumps(abi_document(inputs),indent=2,sort_keys=True)+"\n").encode()
def source_paths(root=ROOT):
 return sorted(set(parent.source_paths(root))|{Path(root)/name for name in PINS}|
  {Path(root)/name for name in (SOURCE_REL,ABI_REL,AUTHOR_REL,TEST_REL,REFERENCE_REL,CASES_REL,DOC_REL)})
def check(root=ROOT):
 inputs=read_inputs(root);source=derive_source(inputs)
 require((Path(root)/SOURCE_REL).read_bytes()==source,"Read HIA differs")
 require((Path(root)/ABI_REL).read_bytes()==abi_bytes(inputs),"Read ABI differs")
 return {"status":"SOURCE_PASS","source":identity(source),"functions":34,
  "unchanged_complete_owner_helpers":29,"complete_mapper_function_inverses":4,
  "native_calls":0,"hia_compilers":0,"new_guests":0}
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--check",action="store_true");args=parser.parse_args()
 inputs=read_inputs()
 if not args.check:
  (ROOT/SOURCE_REL).write_bytes(derive_source(inputs));(ROOT/ABI_REL).write_bytes(abi_bytes(inputs))
 print(json.dumps(check(),sort_keys=True))
if __name__=="__main__":main()
