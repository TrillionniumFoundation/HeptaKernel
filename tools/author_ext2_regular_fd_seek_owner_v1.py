#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author typed ext2 regular-file seek from the frozen regular-stack owner."""
from __future__ import annotations
import argparse,copy,hashlib,json,re,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import author_ext2_regular_fd_stat_owner_stack_v1 as parent
from author_ext2_dir_fd_owner import HIA
SOURCE_REL="src/ext2_regular_fd_seek_owner_v1.hepta"
ABI_REL="compatibility/native-ext2-regular-fd-seek-owner-v1-abi.json"
AUTHOR_REL="tools/author_ext2_regular_fd_seek_owner_v1.py"
TEST_REL="tests/test_author_ext2_regular_fd_seek_owner_v1.py"
REFERENCE_REL="tests/ext2_regular_fd_seek_owner_v1_reference.py"
CASES_REL="tests/ext2_regular_fd_seek_owner_v1_cases.py"
DOC_REL="docs/native-ext2-regular-fd-seek-owner-v1.md"
PARENT_SOURCE="src/ext2_regular_fd_stat_owner_stack_v1.hepta"
PARENT_ABI="compatibility/native-ext2-regular-fd-stat-owner-stack-v1-abi.json"
EXPORTS=list(parent.EXPORTS)
IMPORTS=list(parent.IMPORTS)
DISPATCH="native_ext2_dir_fd_dispatch"
NEW_FUNCTIONS=("rseek1_position","rseek1_regular_seek")
FUNCTION_LIMIT=128
CAPACITY_LOCK="compatibility/hia-link-disjoint-toolchain-lock.json"
CAPACITY_LOCK_SHA256="c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
MASK=(1<<64)-1
MAX_POSITION=(1<<63)-1
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PINS={
 PARENT_SOURCE:dict(bytes=235056,sha256="8e084dac407adeb58f58fe26f2279a4e8f0881cbfb97eee811bc88c24f40bc08",git_blob="f756942c540e13ae0bf179a40589366b2b869910"),
 PARENT_ABI:dict(bytes=29550,sha256="bd5bf2ff0670f35205dd9abdcd5ddc8ecfc03167643a08030fbc1e0e77cccb8d",git_blob="da4d3c6a9f99a18395a1690cafea09e8d6be366d"),
 "tools/author_ext2_regular_fd_stat_owner_stack_v1.py":dict(bytes=14988,sha256="e7799aedf8e265c1e07c5407b6dda6ed02e03acf1da9bbb9d4d580fc2fa087bb",git_blob="503e64ae820a94d13031ddbb83b5a14cc589275e"),
}
MAX_BYTES={1024:17247252480,2048:275415851008,4096:2196873666560}
def identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
             git_blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def require(condition,message):
 if not condition:raise ValueError(message)
def read_inputs(root=ROOT):
 inputs={name:(Path(root)/name).read_bytes() for name in PINS}
 for name,want in PINS.items():require(identity(inputs[name])==want,"Pinned parent differs: "+name)
 return inputs
def functions(source):return parent.functions(source)
def position_function():
 h=HIA()
 offset,origin,cursor,eof,maximum=h.function(NEW_FUNCTIONS[0],
  "offset:u64,origin:u64,cursor:u64,eof:u64,maximum:u64","","u64")
 origin=h.calc("bit.and",[origin,h.const(0xffffffff)])
 h.branch(h.calc("compare.le",[origin,h.const(4)],"bool"),"query",
  [offset,origin,cursor,eof,maximum],"invalid",[])
 offset,origin,cursor,eof,maximum=h.block("query","offset:u64,origin:u64,cursor:u64,eof:u64,maximum:u64")
 query=h.all(h.equal(origin,1),h.equal(offset,0))
 h.branch(query,"tell",[cursor],"set",[offset,origin,cursor,eof,maximum])
 cursor,=h.block("tell","cursor:u64");h.ret(cursor)
 offset,origin,cursor,eof,maximum=h.block("set","offset:u64,origin:u64,cursor:u64,eof:u64,maximum:u64")
 h.branch(h.equal(origin,0),"limit",[offset,maximum],"current",[offset,origin,cursor,eof,maximum])
 offset,origin,cursor,eof,maximum=h.block("current","offset:u64,origin:u64,cursor:u64,eof:u64,maximum:u64")
 h.branch(h.equal(origin,1),"relative",[offset,cursor,maximum],"end",[offset,origin,eof,maximum])
 offset,origin,eof,maximum=h.block("end","offset:u64,origin:u64,eof:u64,maximum:u64")
 h.branch(h.equal(origin,2),"relative",[offset,eof,maximum],"data_or_hole",[offset,origin,eof,maximum])
 offset,base,maximum=h.block("relative","offset:u64,base:u64,maximum:u64")
 position=h.calc("int.add.wrap",[base,offset]);h.jump("limit",[position,maximum])
 offset,origin,eof,maximum=h.block("data_or_hole","offset:u64,origin:u64,eof:u64,maximum:u64")
 h.branch(h.calc("compare.lt",[offset,eof],"bool"),"data",[offset,origin,eof,maximum],"no_address",[])
 offset,origin,eof,maximum=h.block("data","offset:u64,origin:u64,eof:u64,maximum:u64")
 h.branch(h.equal(origin,3),"limit",[offset,maximum],"limit",[eof,maximum])
 position,maximum=h.block("limit","position:u64,maximum:u64")
 h.branch(h.calc("compare.le",[position,maximum],"bool"),"result",[position],"invalid",[])
 position,=h.block("result","position:u64");h.ret(position)
 h.error("invalid",-22);h.error("no_address",-6);h.end()
 return "\n".join(h.lines)+"\n"
def seek_function():
 h=HIA()
 image,context,index=h.function(NEW_FUNCTIONS[1],"image:readbuf,context:mutbuf,index:u64")
 origin=h.calc("bit.and",[h.read(context,40),h.const(0xffffffff)])
 h.branch(h.calc("compare.le",[origin,h.const(4)],"bool"),"query",[image,context,index,origin],"invalid",[])
 image,context,index,origin=h.block("query","image:readbuf,context:mutbuf,index:u64,origin:u64")
 offset=h.read(context,32)
 cursor=h.read(context,h.add(h.calc("int.mul.wrap",[index,h.const(48)]),1104))
 query=h.all(h.equal(origin,1),h.equal(offset,0))
 h.branch(query,"tell",[cursor],"metadata",[image,context,index])
 cursor,=h.block("tell","cursor:u64");h.ret(cursor)
 image,context,index=h.block("metadata","image:readbuf,context:mutbuf,index:u64")
 code=h.call("dfstat1_ext2_super_validate",[image])
 h.branch(h.calc("compare.lt",[code,h.const(1<<63)],"bool"),"inode",[image,context,index],"error",[code])
 image,context,index=h.block("inode","image:readbuf,context:mutbuf,index:u64")
 row=h.add(h.calc("int.mul.wrap",[index,h.const(64)]),192)
 number=h.read(context,h.add(row,24))
 at=h.call("dfstat1_ext2_inode_get",[image,number])
 h.branch(h.calc("compare.lt",[at,h.const(1<<63)],"bool"),"kind",[image,context,index,row,at],"error",[at])
 image,context,index,row,at=h.block("kind","image:readbuf,context:mutbuf,index:u64,row:u64,at:u64")
 mode=h.call("dfstat1_ext2_r16",[image,at])
 kind=h.calc("bit.and",[mode,h.const(0xf000)])
 h.branch(h.equal(kind,0x8000),"size",[image,context,index,row,at],"bad",[])
 image,context,index,row,at=h.block("size","image:readbuf,context:mutbuf,index:u64,row:u64,at:u64")
 size=h.call("dfstat1_ext2_file_size",[image,at]);bound=h.read(context,h.add(row,32))
 h.branch(h.equal(size,bound),"geometry",[image,context,index],"bad",[])
 image,context,index=h.block("geometry","image:readbuf,context:mutbuf,index:u64")
 log=h.call("dfstat1_ext2_r32",[image,h.const(1048)])
 h.branch(h.equal(log,0),"one",[context,index],"two_or_four",[context,index,log])
 context,index,log=h.block("two_or_four","context:mutbuf,index:u64,log:u64")
 h.branch(h.equal(log,1),"two",[context,index],"four_or_bad",[context,index,log])
 context,index,log=h.block("four_or_bad","context:mutbuf,index:u64,log:u64")
 h.branch(h.equal(log,2),"four",[context,index],"bad",[])
 for label,block_size in (("one",1024),("two",2048),("four",4096)):
  context,index=h.block(label,"context:mutbuf,index:u64")
  h.jump("position",[context,index,h.const(MAX_BYTES[block_size])])
 context,index,maximum=h.block("position","context:mutbuf,index:u64,maximum:u64")
 origin=h.calc("bit.and",[h.read(context,40),h.const(0xffffffff)])
 offset=h.read(context,32)
 cursor=h.read(context,h.add(h.calc("int.mul.wrap",[index,h.const(48)]),1104))
 eof=h.read(context,h.add(h.calc("int.mul.wrap",[index,h.const(64)]),224))
 position=h.call(NEW_FUNCTIONS[0],[offset,origin,cursor,eof,maximum])
 h.branch(h.calc("compare.lt",[position,h.const(1<<63)],"bool"),"commit",[context,index,position],"error",[position])
 context,index,position=h.block("commit","context:mutbuf,index:u64,position:u64")
 h.ret(h.call("dfo_commit_cursor",[context,index,position]))
 code,=h.block("error","code:u64");h.ret(code)
 h.error("invalid",-22);h.error("bad",-5);h.end()
 return "\n".join(h.lines)+"\n"

def edits():
 return [
 ("seek_number(stat_v1_number_context,stat_v1_number_number,stat_v1_number_index,stat_v1_number_kind)",
  "seek_number(stat_v1_number_image,stat_v1_number_context,stat_v1_number_number,stat_v1_number_index,stat_v1_number_kind)"),
 ("block seek_number(seek_number_context:mutbuf,seek_number_number:u64,seek_number_index:u64,seek_number_kind:u64)",
  "block seek_number(seek_number_image:readbuf,seek_number_context:mutbuf,seek_number_number:u64,seek_number_index:u64,seek_number_kind:u64)"),
 ("seek_kind(seek_number_context,seek_number_index,seek_number_kind)",
  "seek_kind(seek_number_image,seek_number_context,seek_number_index,seek_number_kind)"),
 ("block seek_kind(seek_kind_context:mutbuf,seek_kind_index:u64,seek_kind_kind:u64)",
  "block seek_kind(seek_kind_image:readbuf,seek_kind_context:mutbuf,seek_kind_index:u64,seek_kind_kind:u64)"),
 ("regular_seek_kind(seek_kind_context,seek_kind_kind)",
  "regular_seek_kind(seek_kind_image,seek_kind_context,seek_kind_index,seek_kind_kind)"),
 ("block regular_seek_kind(regular_seek_kind_context:mutbuf,regular_seek_kind_kind:u64)",
  "block regular_seek_kind(regular_seek_kind_image:readbuf,regular_seek_kind_context:mutbuf,regular_seek_kind_index:u64,regular_seek_kind_kind:u64)"),
 ("  branch regseek_typed unsupported() regular_seek(regular_seek_kind_context)\n",
  "  branch regseek_typed typed_regular_seek(regular_seek_kind_image,regular_seek_kind_context,regular_seek_kind_index) regular_seek(regular_seek_kind_context)\n"),
 ("block directory_seek(directory_seek_context:mutbuf,directory_seek_index:u64)\n",
  'block typed_regular_seek(typed_regular_seek_image:readbuf,typed_regular_seek_context:mutbuf,typed_regular_seek_index:u64)\n'
  '  regseek_result:u64 = call(typed_regular_seek_image,typed_regular_seek_context,typed_regular_seek_index) {"function":"rseek1_regular_seek"}\n'
  '  ret(regseek_result)\n'
  'block directory_seek(directory_seek_context:mutbuf,directory_seek_index:u64)\n'),
 ]
def validate_inputs(inputs):
 require(set(inputs)==set(PINS),"Pinned input inventory differs")
 for name,want in PINS.items():require(identity(inputs[name])==want,"Pinned parent differs: "+name)
def module_capacity(source,root=ROOT):
 raw=(Path(root)/CAPACITY_LOCK).read_bytes()
 require(len(raw)==4436 and hashlib.sha256(raw).hexdigest()==CAPACITY_LOCK_SHA256,"Pinned ordinary capacity lock differs")
 contract=json.loads(raw)
 counts={"functions":len(functions(source)),"blocks":len(re.findall(r"^block ",source,re.M)),
         "instructions":len(re.findall(r"^  ",source,re.M))}
 limits=contract["link_payload_limits"]
 require(limits=={"functions":FUNCTION_LIMIT,"blocks":1536,"instructions":8192},"Ordinary payload capacity differs")
 require(contract["ordinary_core_limits"]==limits,"Ordinary core capacity differs")
 for name,value in counts.items():require(value<=limits[name],"Ordinary payload "+name+" capacity exceeded")
 return {"lock":{"path":CAPACITY_LOCK,**identity(raw)},"counts":counts,"limits":limits,
         "instruction_count_is_nonempty_indented_ir_line_upper_bound":True,
         "compiler_and_policy_unchanged":True}
def derive_source(inputs):
 validate_inputs(inputs)
 original=inputs[PARENT_SOURCE].decode();old=functions(original)
 require(len(old)==126 and not set(NEW_FUNCTIONS)&set(old),"Parent function inventory differs")
 dispatch=old[DISPATCH]
 for before,after in edits():
  require(dispatch.count(before)==1,"Missing/ambiguous dispatch edit")
  dispatch=dispatch.replace(before,after,1)
 extra=position_function()+seek_function()
 source=original.replace(old[DISPATCH],dispatch+extra,1)
 require(len(functions(source))==128,"Candidate function inventory differs")
 module_capacity(source)
 restore_parent(source.encode(),inputs)
 return source.encode()
def restore_parent(raw,inputs):
 validate_inputs(inputs)
 source=raw.decode();actual=functions(source)
 original=inputs[PARENT_SOURCE].decode();old=functions(original)
 require(set(actual)==set(old)|set(NEW_FUNCTIONS),"Candidate function names differ")
 for name in old:
  if name!=DISPATCH:require(actual[name]==old[name],"Untouched complete function differs: "+name)
 extras=(position_function(),seek_function())
 for name,body in zip(NEW_FUNCTIONS,extras):
  require(actual[name]==body and source.count(body)==1,"New helper differs: "+name)
  source=source.replace(body,"",1)
 restored=actual[DISPATCH]
 for before,after in reversed(edits()):
  require(restored.count(after)==1,"Ambiguous inverse dispatch edit")
  restored=restored.replace(after,before,1)
 require(restored==old[DISPATCH],"Complete dispatcher inverse differs")
 source=source.replace(actual[DISPATCH],restored,1)
 require(source.encode()==inputs[PARENT_SOURCE],"Complete source inverse differs")
 return source.encode()

def abi_document(inputs):
 validate_inputs(inputs)
 abi=copy.deepcopy(json.loads(inputs[PARENT_ABI]))
 ancestor={"source":abi["source"],"derived_from":abi["derived_from"],
           "regular_source_inverse":abi["regular_v1"].pop("full_source_inverse"),
           "stack_source_split":abi.pop("stack_source_split")}
 abi["schema"]="heptakernel.native-ext2-regular-fd-seek-owner-v1-abi.v1"
 abi["source"]={"path":SOURCE_REL,**identity(derive_source(inputs))}
 abi["seek_v1_ancestor"]=ancestor
 abi["ordinary_payload_capacity"]=module_capacity(derive_source(inputs).decode())
 abi["derived_from"]={"source":PARENT_SOURCE,"source_identity":PINS[PARENT_SOURCE],
  "abi":PARENT_ABI,"abi_identity":PINS[PARENT_ABI],
  "commit":"233a782ec444ff4bb76b50d5ec347f9922f2e18b",
  "original_function_count":126,"candidate_function_count":128,
  "preserved_complete_functions":125,"modified_original_functions":[DISPATCH],
  "added_functions":list(NEW_FUNCTIONS),"ordered_dispatch_edits":8,
  "complete_dispatch_inverse_required":True,"complete_module_inverse_required":True,
  "unchanged_exports_imports_shapes":True}
 abi["dispatch"]["8"]="Kind1 keeps original dense seek; kind2 keeps SET0/CUR0; kind3 implements low32-whence SET/CUR/END/DATA/HOLE with ext2 s_maxbytes, shared OFD cursor, original generation/mirror publication."
 abi["cursor"]["ext2_regular"]="Initial zero; SET/CUR/END/DATA/HOLE use the canonical shared cursor and actual ext2 s_maxbytes. No-op and CUR0 leave every byte unchanged."
 abi["excluded"]=["Kind3 data IO and file block mapping" if x=="Kind3 seek/data IO and file block mapping" else x for x in abi["excluded"]]
 abi["mutation"]["regular_seek"]="Refusals and unchanged-position successes preserve image, complete context and complete output. A changed position uses the unchanged canonical cursor/generation transaction, typed-row generation refresh and complete mirror update; image/output/request and inode payloads remain unchanged."
 abi["order"]["regular_seek"]=[
  "Original shape, complete common guard and low32 FD lookup precede seek routing.",
  "Low32 whence outside 0..4 returns EINVAL before image access.",
  "CUR with offset zero returns the current canonical OFD position without image access or generation mutation.",
  "Other seeks reuse original super_validate and inode_get, then require regular type and exact bound logical size; admission errors propagate before any write.",
  "Compute maximum from the admitted 1024/2048/4096-byte block profile using pinned Linux ext2_max_size.",
  "Apply pinned generic_file_llseek offset/origin rules, including ENXIO for DATA/HOLE offset outside EOF and EINVAL for final negative or above-maximum positions.",
  "Unchanged position returns unchanged even at terminal generation; changed position with UINT64_MAX generation returns EOVERFLOW without writes.",
  "Changed position uses the unchanged dfo_commit_cursor and dfo_refresh, preserving alias references and metadata."]
 abi["seek_v1"]={
  "kind":3,"syscall":8,"same_immutable_image_lifetime_is_precondition":True,
  "linux_baseline_commit":LINUX_COMMIT,
  "linux_sources":["fs/ext2/file.c","fs/ext2/super.c","fs/read_write.c"],
  "maximum_bytes_by_block_size":{str(k):v for k,v in MAX_BYTES.items()},
  "logical_sparse_size_and_seek_limit_are_distinct":True,
  "whence_normalization":"low 32 bits; 0..4 accepted; other values EINVAL",
  "offset_representation":"64-bit signed off_t carried as u64; wrapping addition followed by nonnegative ext2 maximum bound",
  "query":"CUR with zero offset returns current position without image access or state mutation, including terminal OFD generation",
  "data":"offset interpreted unsigned for offset < EOF; otherwise ENXIO; successful position is offset",
  "hole":"offset interpreted unsigned for offset < EOF; otherwise ENXIO; successful position is EOF",
  "sparse_map_inspected":False,"generic_linux_data_hole_semantics":True,
  "ordinary_metadata_admission":"Other seeks recheck the existing superblock/inode parser, regular type, and bound size before cursor mutation.",
  "validation_before_generation":True,"unchanged_position_requires_generation_increment":False,
  "changed_position_uses_original_commit_cursor":True,"generation_exhaustion_errno":75,
  "full_source_inverse":{"original_functions":126,"total_functions":128,"unchanged_function_count":125,
    "modified_original_functions":[DISPATCH],"added_functions":list(NEW_FUNCTIONS),
    "complete_prior_source_recovered":True},
  "new_hia_compilers":0,"new_native_calls":0,"new_guests":0,
  "compiled_stack_qualified":False,"ordinary_standalone_policy":{"capacity_bytes":65536,"minimum_capacity_multiple":3,"reserve_bytes":4096},
  "source_only":True,"default_runtime_integrated":False}
 return abi

def abi_bytes(inputs):
 return (json.dumps(abi_document(inputs),indent=2,sort_keys=True)+"\n").encode()
def source_paths(root=ROOT):
 return sorted(set(parent.source_paths(root))|{Path(root)/p for p in
   (SOURCE_REL,ABI_REL,AUTHOR_REL,TEST_REL,REFERENCE_REL,CASES_REL,DOC_REL,CAPACITY_LOCK)})
def check(root=ROOT):
 inputs=read_inputs(root)
 require((Path(root)/SOURCE_REL).read_bytes()==derive_source(inputs),"Generated source differs")
 require((Path(root)/ABI_REL).read_bytes()==abi_bytes(inputs),"Generated ABI differs")
 return {"status":"SOURCE_PASS","source":identity(derive_source(inputs)),"functions":128,
         "unchanged_complete_functions":125,"native_calls":0,"compiler_processes":0,
         "ordinary_payload_capacity":module_capacity((Path(root)/SOURCE_REL).read_text(),root)}
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--check",action="store_true")
 args=parser.parse_args();inputs=read_inputs()
 if not args.check:
  (ROOT/SOURCE_REL).write_bytes(derive_source(inputs))
  (ROOT/ABI_REL).write_bytes(abi_bytes(inputs))
 print(json.dumps(check(),sort_keys=True))
if __name__=="__main__":main()
