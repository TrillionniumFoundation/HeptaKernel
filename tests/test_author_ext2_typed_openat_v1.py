#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source-only inverse and actual-new-IR controls for bounded typed openat.

Synthetic helper models stand in for the pinned original owner, parser and linear
provider. No HIA compiler, decoder, native library, Linux syscall or guest runs.
The separate logical-tree model suite owns complete ext2/full-owner goldens.
"""
from __future__ import annotations
import copy,json,re,struct,sys,unittest
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_ext2_typed_openat_v1 as author
MASK=(1<<64)-1
CONTEXT=1336192
RESULTS={}
def word(buf,offset=0):return struct.unpack_from("<Q",buf,offset)[0]
def put(buf,offset,value):struct.pack_into("<Q",buf,offset,value&MASK)
def signed(value):return value-(1<<64) if value>=1<<63 else value

def parse(body):
 matches=list(re.finditer(r"^block (\w+)\(([^)]*)\)\n",body,re.M));blocks={}
 for i,m in enumerate(matches):
  stop=matches[i+1].start() if i+1<len(matches) else body.rfind("end\n")
  fields=[tuple(x.split(":")) for x in m[2].split(",")] if m[2] else []
  require_types={"u64","u32","u8","usize","bool","readbuf","mutbuf"}
  assert all(kind in require_types for _,kind in fields)
  lines=body[m.end():stop].splitlines();operations=[]
  for line in lines[:-1]:
   op=re.fullmatch(r"  (?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?",line)
   assert op,line
   name,kind,ignored,operation,args,attrs=op.groups()
   operations.append((name or ignored,kind,operation,args.split(",") if args else [],json.loads(attrs) if attrs else {}))
  blocks[m[1]]=(fields,operations,lines[-1].strip())
 assert len(blocks)==len(matches) and "start" in blocks
 return blocks

class SyntheticHelpers:
 def __init__(self,*,bound=True,capacity=0,super_errno=0,linear_errno=0):
  self.events=[];self.bound=bound;self.capacity=capacity;self.super_errno=super_errno;self.linear_errno=linear_errno
  self.block_size=1024;self.blocks=128
  self.nodes={
   2:{"kind":"dir","size":1024,"entries":[(b"sub",3),(b"file",4),(b"\xff",5)]},
   3:{"kind":"dir","size":1024,"entries":[(b"leaf",4),(b".",4),(b"..",4)]},
   4:{"kind":"regular","size":17,"entries":[]},
   5:{"kind":"regular","size":0,"entries":[]}}
 def invoke(self,name,args):
  event={"function":name}
  if name=="dfo_op_state_at":event["offset"]=args[1]
  if name in ("dfstat1_ext2_inode_get","drf1_regular_size"):event["inode"]=args[1]
  if name=="top_raw_dir_find":
   event["name"]=bytes(args[1])[args[3]>>32:(args[3]>>32)+(args[3]&0xffffffff)].hex()
  self.events.append(event)
  if name=="dfo_bound":return self.bound
  if name=="dfo_op_allocate":return self.capacity&MASK
  if name=="dfo_op_state_at":return word(*args)
  if name=="dfo_lookup":
   context,fd=args;fd&=0xffffffff
   if fd>=8:return MASK
   obj=word(context,712+32*fd)
   return obj-1 if obj else MASK
  if name=="dfstat1_ext2_super_validate":return -self.super_errno&MASK
  if name=="dfstat1_ext2_inode_get":
   _,inode=args;node=self.nodes.get(inode)
   if not node:return -5&MASK
   if node.get("errno"):return -node["errno"]&MASK
   if node["kind"]=="symlink":return -40&MASK
   if node["kind"] not in ("dir","regular"):return -95&MASK
   return inode*256
  if name=="dfstat1_ext2_r16":
   inode=args[1]//256;return {"dir":16384,"regular":32768}[self.nodes[inode]["kind"]]
  if name=="dfstat1_ext2_file_size":return self.nodes[args[1]//256]["size"]
  if name=="dfstat1_ext2_block_size":return self.block_size
  if name=="dfstat1_ext2_r32":
   assert args[1]==1028;return self.blocks
  if name=="top_raw_dir_find":
   _,path,at,packed=args;part=bytes(path)[packed>>32:(packed>>32)+(packed&0xffffffff)]
   found=None
   for candidate,child in self.nodes[at//256]["entries"]:
    if child==0:continue
    if not candidate or b"/" in candidate or b"\0" in candidate or len(candidate)>255:return -5&MASK
    if candidate==part:
     if found is not None:return -5&MASK
     found=child
   return found if found is not None else -2&MASK
  if name=="native_ext2_dir_linear":
   image,query,output=args;inode=word(query)
   if self.linear_errno:return -self.linear_errno&MASK
   node=self.nodes[inode]
   if node["kind"]!="dir":return -20&MASK
   size=node["size"]
   if size>1048576:return -95&MASK
   if size==0 or size%self.block_size or size>self.blocks*self.block_size:return -5&MASK
   output[:size]=b"D"*size
   return size
  if name=="drf1_regular_size":
   image,inode=args;node=self.nodes[inode]
   if self.super_errno:return -self.super_errno&MASK
   if node["kind"]!="regular":return -21&MASK
   return node["size"]
  if name=="dfo_op_put":
   context,offset,value=args;put(context,offset,value);return 0
  if name=="dfo_op_publish":
   state,plan,flags,inode=args
   assert plan==0
   put(state,0,word(state,0)+1);put(state,8,1);put(state,16,1)
   return 0
  if name=="dfo_refresh":return 0
  if name=="control_wrong_zero":return 0
  raise AssertionError(("unmodeled original helper",name))

class ActualNewIR:
 def __init__(self,source,helpers):
  self.functions=author.functions(source);self.helpers=helpers
  names=set(author.NEW_FUNCTIONS)|set(author.ADAPTER_NAMES.values())|{"top_resolve_at_v1"}
  self.blocks={name:parse(self.functions[name]) for name in names}
  self.visits=[];self.steps=0
 def call(self,name,args):
  if name not in self.blocks:return self.helpers.invoke(name,args)
  label="start";arguments=args
  while True:
   self.steps+=1;assert self.steps<200000
   fields,ops,term=self.blocks[name][label];assert len(fields)==len(arguments),(name,label)
   env=dict(zip((n for n,_ in fields),arguments));self.visits.append((name,label))
   for target,kind,op,names,attrs in ops:
    v=[env[n] for n in names]
    if op=="const":value=attrs["value"]
    elif op=="call":value=self.call(attrs["function"],v)
    elif op=="buffer.len":value=len(v[0])
    elif op=="buffer.load":value=v[0][v[1]]
    elif op in ("borrow.read_range","borrow.mut_range"):
     assert 0<=v[1]<=len(v[0]) and 0<=v[2]<=len(v[0])-v[1]
     value=memoryview(v[0])[v[1]:v[1]+v[2]]
    elif op=="loan.end":value=None
    elif op=="buffer.store":v[0][v[1]]=v[2];value=None
    elif op=="int.cast":value=int(v[0])&((1<<{"u8":8,"u32":32}.get(kind,64))-1)
    elif op=="int.add.wrap":value=(v[0]+v[1])&MASK
    elif op=="int.sub.wrap":value=(v[0]-v[1])&MASK
    elif op=="int.mul.wrap":value=(v[0]*v[1])&MASK
    elif op=="int.shl.checked":assert 0<=v[1]<64;value=(v[0]<<v[1])&MASK
    elif op=="int.shr.checked":assert 0<=v[1]<64;value=v[0]>>v[1]
    elif op=="bit.and":value=v[0]&v[1]
    elif op=="bit.or":value=v[0]|v[1]
    elif op=="compare.eq":value=v[0]==v[1]
    elif op=="compare.ne":value=v[0]!=v[1]
    elif op=="compare.lt":value=v[0]<v[1]
    elif op=="compare.le":value=v[0]<=v[1]
    elif op=="compare.gt":value=v[0]>v[1]
    elif op=="compare.ge":value=v[0]>=v[1]
    elif op=="bool.and":value=v[0] and v[1]
    elif op=="bool.or":value=v[0] or v[1]
    elif op=="select":value=v[1] if v[0] else v[2]
    else:raise AssertionError(op)
    if target!="_":
     if kind=="bool":assert type(value) is bool
     elif kind in ("u64","u32","u8","usize"):assert type(value) is int and 0<=value<=MASK
     env[target]=value
   ret=re.fullmatch(r"ret\((\w+)\)",term)
   if ret:return env[ret[1]]
   jump=re.fullmatch(r"jump (\w+)\(([^)]*)\)",term)
   if jump:label,values=jump.groups()
   else:
    branch=re.fullmatch(r"branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)",term);assert branch,term
    cond,yes,ya,no,na=branch.groups();assert type(env[cond]) is bool
    label,values=(yes,ya) if env[cond] else (no,na)
   arguments=[env[n] for n in values.split(",")] if values else []

def fixture(path=b"file",*,fd=4294967196,flags=0,number=257,nul=True):
 context=bytearray(b"\xa7"*CONTEXT)
 context[704:9696]=bytes(8992)
 put(context,0,number);put(context,24,fd);put(context,32,0xfeedabcd12345678);put(context,40,flags)
 captured=(path+(b"\0" if nul else b"")).ljust(4096,b"\x91")
 assert len(captured)==4096
 return b"\xb4"*2048,bytes(context),captured

def run(source,path=b"file",*,helpers=None,entry=None,args=None,**kw):
 helper=helpers or SyntheticHelpers();image,before,captured=fixture(path,**kw);context=bytearray(before)
 ir=ActualNewIR(source,helper)
 result=ir.call(entry or author.EXPORT,args if args is not None else [image,context,captured])
 return (result,bytes(context),captured),helper,ir,(image,before,captured)

def branch_choice(body,label,choose):
 start=body.index("\nblock "+label+"(");end=body.find("\nblock ",start+1)
 if end<0:end=body.rfind("\nend\n")
 block=body[start:end];line=block.splitlines()[-1]
 m=re.fullmatch(r"  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)",line);assert m
 _,yes,ya,no,na=m.groups();target,args=(yes,ya) if choose else (no,na)
 return body[:start]+block.replace(line,"  jump "+target+"("+args+")")+body[end:]

class TypedOpenatSourceTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.inputs=author.read_inputs()
  cls.raw=(ROOT/author.SOURCE_REL).read_bytes();cls.source=cls.raw.decode()
  cls.functions=author.functions(cls.source)
 def test_exact_derivation_abi_capacity_and_all_pins(self):
  self.assertEqual(self.raw,author.derive_source(self.inputs))
  self.assertEqual((ROOT/author.ABI_REL).read_bytes(),author.abi_bytes(self.inputs))
  abi=author.abi_document(self.inputs)
  self.assertEqual(abi["parameter_codes"],[6,7,6]);self.assertEqual(abi["register_words"],6)
  self.assertEqual(abi["parameters"],["image:readbuf","context:mutbuf","captured_path:readbuf"])
  self.assertEqual(abi["exports"],[author.EXPORT])
  self.assertEqual(abi["imports"],[author.linear_import(self.inputs)])
  self.assertEqual(abi["imports"][0]["parameters"],[6,6,7])
  self.assertFalse(abi["default_runtime_integrated"])
  self.assertEqual(author.check()["status"],"SOURCE_PASS")
  for path in self.inputs:
   changed=dict(self.inputs);changed[path]+=b"\n"
   with self.assertRaises(ValueError):author.derive_source(changed)
  RESULTS["capacity"]=author.module_capacity(self.source,self.inputs)
  RESULTS["full_input_pin_controls"]=len(self.inputs)
 def test_complete_owner_parser_and_adapter_inverses(self):
  report=author.inverse_report(self.raw,self.inputs)
  self.assertEqual(report["original_owner_functions"],128)
  self.assertEqual(report["original_two_open_closure_functions"],36)
  self.assertEqual(len(report["shared_parser_helpers"]),8)
  self.assertEqual(len(report["parser_inverses"]),14)
  raw=author.functions(self.inputs[author.PARSER].decode())
  resolve_only,_=author.closure(raw,("resolve",))
  full,_=author.closure(raw,("resolve","super_validate"))
  self.assertEqual(len(resolve_only),13);self.assertNotIn("super_validate",resolve_only)
  self.assertEqual(set(full),set(author.RAW_NAMES))
  self.assertTrue(all(row["complete_body_equal"] for row in report["parser_inverses"]))
  own=author.functions(self.inputs[author.OWNER].decode())
  for old,new in author.ADAPTER_NAMES.items():
   adapted=self.functions[new];original=own[old]
   self.assertEqual(adapted[adapted.index("block publish("):],original[original.index("block publish("):])
   self.assertNotIn("start_output",adapted);self.assertNotIn("metadata_output",adapted)
   changed=adapted.replace("ret(","retx(",1)
   with self.assertRaises(ValueError):author.inverse_report(self.source.replace(adapted,changed),self.inputs)
  RESULTS["inverses"]=report
 def test_original_linear_normal_error_boundary(self):
  table=author.functions(self.inputs[author.LINEAR].decode())
  self.assertEqual({n for n,b in table.items() if "buffer.store(" in b},{"edl_read_copy"})
  entry=table[author.IMPORT];copy_block=entry[entry.index("block copy("):entry.index("block error(")]
  self.assertEqual(copy_block.count('{"function":"edl_read_copy"}'),1)
  self.assertTrue(copy_block.endswith("  ret(copy_result)\n"));self.assertNotIn("branch ",copy_block)
  self.assertEqual(re.findall(r"  ret\(([^)]+)\)",table["edl_read_copy"]),["finish_count"])
  self.assertIn("branch nonzero_valid preflight(",entry);self.assertIn(") bad()\nblock copy(",entry)
  result,helper,ir,before=run(self.source,b"/",helpers=SyntheticHelpers(linear_errno=5))
  self.assertEqual(signed(result[0]),-5)
  expected=bytearray(before[1]);put(expected,23328,2)
  self.assertEqual(result[1],bytes(expected))
  self.assertEqual(result[1][:128],before[1][:128]);self.assertEqual(result[2],before[2])
  RESULTS["normal_directory_refusal_context_exception"]=[23328,23336]
 def test_full_linux_macro_provenance_and_capacity_before_path(self):
  fileh=self.inputs["tests/linux_reference/typed_openat_locked/include/linux/file.h"].decode()
  segment=fileh[fileh.index("#define __FD_PREPARE_INIT"):fileh.index("/*\n * FD_PREPARE -")]
  self.assertLess(segment.index("get_unused_fd_flags"),segment.index("if (likely(fdf.__fd >= 0))"))
  self.assertLess(segment.index("if (likely(fdf.__fd >= 0))"),segment.index("fdf.__file = (_file_owned)"))
  openc=self.inputs["tests/linux_reference/typed_openat_locked/fs/open.c"].decode()
  begin=openc.index("static int do_sys_openat2(");end=openc.index("\nint do_sys_open(",begin);text=openc[begin:end]
  self.assertLess(text.index("CLASS(filename_flags"),text.index("FD_ADD"))
  self.assertIn("FD_ADD(how->flags, do_file_open(dfd, name, &op))",text)
  namei=self.inputs["tests/linux_reference/typed_openat_locked/fs/namei.c"].decode()
  begin=namei.index("struct file *do_file_open(");end=namei.index("struct file *do_file_open_root",begin)
  self.assertLess(namei[begin:end].index("IS_ERR(pathname)"),namei[begin:end].index("path_openat"))
  for path,nul in ((b"",True),(b"x"*4096,False)):
   result,h,ir,before=run(self.source,path,nul=nul,helpers=SyntheticHelpers(capacity=-24))
   self.assertEqual(signed(result[0]),-24);self.assertEqual(result[1:],before[1:])
   self.assertNotIn(("top_capture_v1","start"),ir.visits)

 def test_actual_entry_synthetic_tree_paths_and_flags(self):
  specs=[(b"file",0,0),(b"sub/leaf",0,0),(b"//sub///leaf",0,0),(b"\xff",0,0),
   (b"/",65536,0),(b".",0,0),(b"./file",524288,0),(b"../file",0,0),
   (b"/../file",0,0),(b"sub/.",589824,0),(b"sub/..",0,-95),
   (b"file/",0,-20),(b"file/.",0,-20),(b"file",65536,-20),
   (b"missing",0,-2),(b"",0,-2),(b"sub/"+b"z"*256,0,-36)]
  summaries=[]
  for path,flags,expected in specs:
   result,h,ir,before=run(self.source,path,flags=flags)
   self.assertEqual(signed(result[0]),expected,(path,flags,h.events))
   self.assertEqual(result[1][:128],before[1][:128]);self.assertEqual(result[2],before[2])
   if expected<0:self.assertEqual(result[1],before[1],path)
   if path in (b".",b"/",b"sub/."):
    names=[row.get("name") for row in h.events if row["function"]=="top_raw_dir_find"]
    self.assertNotIn(b".".hex(),names)
   summaries.append({"path_hex":path.hex(),"flags":flags,"return":expected,"new_ir_blocks":len(ir.visits)})
  for flags in (0,65536,524288,589824):
   result,_,_,before=run(self.source,b"/",flags=flags+(0x12345678<<32))
   self.assertEqual(result[0],0);self.assertEqual(result[1][:128],before[1][:128])
  for flags in (1,2,3,64,128,512,1024,0xffffffff):
   result,h,ir,before=run(self.source,b"",flags=flags,helpers=SyntheticHelpers(capacity=-24))
   self.assertEqual(signed(result[0]),-95);self.assertEqual(result[1:],before[1:])
   self.assertNotIn("dfo_op_allocate",[x["function"] for x in h.events])
  RESULTS["actual_new_ir_synthetic_paths"]=summaries
 def test_current_inode_length_dot_geometry_precedence(self):
  bad=SyntheticHelpers();bad.nodes[2]["size"]=0
  result,h,ir,before=run(self.source,b".",helpers=bad)
  self.assertEqual(signed(result[0]),-5)
  expected=bytearray(before[1]);put(expected,23328,2);self.assertEqual(result[1],bytes(expected))
  self.assertNotIn("top_raw_dir_find",[r["function"] for r in h.events])
  for path,expected in ((b"x"*256,-36),(b"file",-5)):
   h=SyntheticHelpers();h.nodes[2]["size"]=0
   result,_,_,before=run(self.source,path,helpers=h)
   self.assertEqual(signed(result[0]),expected);self.assertEqual(result[1:],before[1:])
  h=SyntheticHelpers();h.nodes[3]["size"]=0
  result,_,_,before=run(self.source,b"sub/..",helpers=h)
  self.assertEqual(signed(result[0]),-95);self.assertEqual(result[1:],before[1:])
  h=SyntheticHelpers();h.nodes[2]["kind"]="regular"
  result,_,_,before=run(self.source,b"x"*256,helpers=h)
  self.assertEqual(signed(result[0]),-20);self.assertEqual(result[1:],before[1:])
 def test_relative_binding_absolute_ignore_and_full_word_number(self):
  def invoke(path,*,fd=0,kind=2,inode=3,size=1024,helper=None):
   image,before,captured=fixture(path,fd=fd)
   context=bytearray(before);put(context,712,1);put(context,192,kind);put(context,216,inode);put(context,224,size)
   original=bytes(context);h=helper or SyntheticHelpers();ir=ActualNewIR(self.source,h)
   ret=ir.call(author.EXPORT,[image,context,captured])
   return ret,bytes(context),original,h,ir
  for kind,expected in ((1,-20),(3,-20),(2,0)):
   ret,after,before,h,ir=invoke(b"leaf",kind=kind)
   self.assertEqual(signed(ret),expected);self.assertEqual(after[:128],before[:128])
   if expected<0:self.assertEqual(after,before)
  ret,after,before,_,_=invoke(b"leaf",size=2048)
  self.assertEqual(signed(ret),-5);self.assertEqual(after,before)
  ret,after,before,_,_=invoke(b".",inode=4,size=17)
  self.assertEqual(signed(ret),-5);self.assertEqual(after,before)
  ret,after,before,_,_=invoke(b"leaf",size=2048,helper=SyntheticHelpers(super_errno=95))
  self.assertEqual(signed(ret),-95);self.assertEqual(after,before)
  for fd in (0xffffffff,8,123456):
   result,h,_,before=run(self.source,b"/file",fd=fd)
   self.assertEqual(result[0],0);self.assertNotIn("dfo_lookup",[e["function"] for e in h.events])
   result,h,_,before=run(self.source,b"file",fd=fd)
   self.assertEqual(signed(result[0]),-9);self.assertEqual(result[1:],before[1:])
  for number in (0,17,256,258,257+(1<<32),MASK):
   result,h,_,before=run(self.source,b"file",number=number)
   self.assertEqual(signed(result[0]),-38);self.assertEqual(result[1:],before[1:])
   self.assertEqual([e["function"] for e in h.events],["dfo_bound","dfo_op_state_at"])

 def test_capture_component_boundaries_and_raw_bytes(self):
  for count in (0,1,255,256,4095):
   raw=(b"x"*count+b"\0").ljust(4096,b"\x81");ir=ActualNewIR(self.source,SyntheticHelpers())
   self.assertEqual(ir.call("top_capture_v1",[raw]),count)
  ir=ActualNewIR(self.source,SyntheticHelpers())
  self.assertEqual(signed(ir.call("top_capture_v1",[b"x"*4096])),-36)
  for value,wanted in ((b".",1),(b"..",2),(b"...",0),(b"\xff",0),(b"x"*255,0),(b"x"*256,-36)):
   ir=ActualNewIR(self.source,SyntheticHelpers())
   self.assertEqual(signed(ir.call("top_component_class_v1",[value,0,len(value)])),wanted)
  h=SyntheticHelpers();h.nodes[2]["entries"].append((b"x"*255,4))
  result,h,_,before=run(self.source,b"x"*255,helpers=h)
  self.assertEqual(result[0],0);self.assertEqual(result[2],before[2])
  image,before,_=fixture();context=bytearray(before)
  path=(b"file\0/does-not-exist"+b"x"*4096)[:4096]
  h=SyntheticHelpers();ir=ActualNewIR(self.source,h)
  self.assertEqual(ir.call(author.EXPORT,[image,context,path]),0)
  self.assertEqual([e["name"] for e in h.events if e["function"]=="top_raw_dir_find"],[b"file".hex()])
 def test_full_scan_unchanged_scope_is_explicit(self):
  for entries in ([(b"file",4),(b"file",4)],[(b"file",4),(b"bad/name",5)],[(b"file",4),(b"bad\0name",5)]):
   h=SyntheticHelpers();h.nodes[2]["entries"]=entries
   result,_,_,before=run(self.source,b"file",helpers=h)
   self.assertEqual(signed(result[0]),-5);self.assertEqual(result[1:],before[1:])
  h=SyntheticHelpers();h.nodes[2]["entries"]=[(b"unselected",999),(b"other",4),(b"other",4),(b"file",4)]
  result,_,_,_=run(self.source,b"file",helpers=h);self.assertEqual(result[0],0)
  RESULTS["parser_seam_scope"]="Synthetic directory records only; exact 14-function inverses bind original raw scan, no native/parser requalification"
 def test_shape_bound_and_private_packed_result(self):
  image,before,path=fixture()
  for size in (0,128,CONTEXT-1,CONTEXT+1):
   context=bytearray(b"\xa1"*size);original=bytes(context);h=SyntheticHelpers();ir=ActualNewIR(self.source,h)
   self.assertEqual(signed(ir.call(author.EXPORT,[image,context,path])),-22)
   self.assertEqual(bytes(context),original);self.assertEqual(h.events,[])
  for size in (0,4095,4097):
   context=bytearray(before);h=SyntheticHelpers();ir=ActualNewIR(self.source,h)
   self.assertEqual(signed(ir.call(author.EXPORT,[image,context,b"x"*size])),-22)
   self.assertEqual(bytes(context),before);self.assertEqual(h.events,[])
  result,h,ir,roots=run(self.source,b"",number=0,flags=1,helpers=SyntheticHelpers(bound=False,capacity=-24))
  self.assertEqual(signed(result[0]),-5);self.assertEqual(result[1:],roots[1:])
  for value,expected in ((b"file",(3<<32)|4),(b"/",(2<<32)|2),(b"sub",(2<<32)|3)):
   image,before,path=fixture(value);context=bytearray(before);ir=ActualNewIR(self.source,SyntheticHelpers())
   self.assertEqual(ir.call("top_prepare_v1",[image,context,path]),expected)
   self.assertEqual(bytes(context),before)
 def test_actual_ir_wrong_route_offset_bound_and_mutation_controls(self):
  prep=self.functions["top_prepare_v1"];resolver=self.functions["top_resolve_at_v1"]
  wrong_flags=prep.replace('flags_at:u64 = const() {"value":40}','flags_at:u64 = const() {"value":32}')
  wrong_nr=prep.replace('  number_expected:u64 = const()', '  number_mask:u64 = const() {"value":4294967295}\n  number_low:u64 = bit.and(number_raw,number_mask)\n  number_expected:u64 = const()').replace("compare.eq(number_raw,number_expected)","compare.eq(number_low,number_expected)")
  wrong_trim=prep.replace('resolve_count:usize = int.cast(resolve_length) {"mode":"wrap"}','resolve_count:usize = const() {"value":4096}')
  wrong_parent=branch_choice(resolver,"parent_root",True)
  wrong_dot=resolver.replace('{"function":"top_component_class_v1"}','{"function":"control_wrong_zero"}')
  no_capacity=branch_choice(prep,"capacity",True)
  # The deliberate write is invalid read-only IR and must also be detected by
  # whole-root observations, without invoking a compiler.
  mutation=prep.replace('  number_at:u64 = const() {"value":0}','  mutation_at:u64 = const() {"value":24}\n  mutation_zero:u64 = const() {"value":0}\n  mutation_done:u32 = call(number_context,mutation_at,mutation_zero) {"function":"dfo_op_put"}\n  number_at:u64 = const() {"value":0}')
  controls=[
   ("flags-read-opaque-pointer",prep,wrong_flags,b"file",{},SyntheticHelpers()),
   ("syscall-low32-truncation",prep,wrong_nr,b"file",{"number":257+(1<<32)},SyntheticHelpers()),
   ("missing-first-nul-trim",prep,wrong_trim,b"file",{},SyntheticHelpers()),
   ("invented-nonroot-parent",resolver,wrong_parent,b"sub/..",{},SyntheticHelpers()),
   ("disk-dot-lookup",resolver,wrong_dot,b".",{},SyntheticHelpers()),
   ("skipped-capacity",prep,no_capacity,b"",{},SyntheticHelpers(capacity=-24)),
   ("request-overwrite",prep,mutation,b"file",{},SyntheticHelpers())]
  for name,old,new,path,kw,h in controls:
   candidate=self.source.replace(old,new);self.assertNotEqual(candidate,self.source)
   expected,_,_,_=run(self.source,path,helpers=copy.deepcopy(h),**kw)
   observed,_,_,_=run(candidate,path,helpers=copy.deepcopy(h),**kw)
   self.assertNotEqual(observed,expected,name)
  adapter=self.functions["top_dir_open_explicit_v1"]
  missing=adapter.replace('{"function":"native_ext2_dir_linear"}','{"function":"control_wrong_zero"}')
  expected,_,_,_=run(self.source,b"/")
  observed,h,_,_=run(self.source.replace(adapter,missing),b"/")
  self.assertNotEqual(observed,expected)
  self.assertNotIn("native_ext2_dir_linear",[e["function"] for e in h.events])
  RESULTS["synthetic_actual_ir_mutants"]=[row[0] for row in controls]+["missing-linear-provider"]

def main():
 suite=unittest.defaultTestLoader.loadTestsFromTestCase(TypedOpenatSourceTests)
 result=unittest.TextTestRunner(verbosity=2).run(suite)
 print(json.dumps({"schema":"heptakernel.ext2-typed-openat-v1-source-controls.v1","status":"PASS" if result.wasSuccessful() else "FAIL","tests":result.testsRun,"errors":len(result.errors),"failures":len(result.failures),"results":RESULTS,"scope":"Actual new HIA IR interpreted with explicitly synthetic original-helper seams; separate model suite supplies independent raw-ext2/full-owner cases","new_hia_compilers":0,"new_decoders":0,"new_gates":0,"new_native_libraries":0,"new_native_calls":0,"new_guests":0},sort_keys=True))
 if not result.wasSuccessful():raise SystemExit(1)
if __name__=="__main__":main()
