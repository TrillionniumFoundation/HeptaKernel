#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret the actual new HIA entry against independently authored full roots.

Unchanged private helpers are explicit Python model seams. This does not execute
machine code or qualify those helper implementations anew.
"""
from __future__ import annotations
import functools,hashlib,json,re,struct,sys,unittest
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import author_ext2_regular_read_owner_v1 as author
import ext2_regular_read_owner_v1_reference as model
import ext2_regular_read_owner_v1_cases as cases
MASK=(1<<64)-1
RESULTS={}
@functools.lru_cache(maxsize=32)
def parse_entry(source):
 assert source.startswith("fn "+author.EXPORT+"(")
 found=list(re.finditer(r"^block (\w+)\(([^)]*)\)\n",source,re.M))
 blocks={}
 for i,m in enumerate(found):
  end=found[i+1].start() if i+1<len(found) else source.rfind("end\n")
  fields=[x.split(":") for x in m[2].split(",")] if m[2] else []
  assert all(t in ("u64","bool","readbuf","mutbuf") for _,t in fields)
  lines=source[m.end():end].splitlines();ops=[]
  for line in lines[:-1]:
   x=re.fullmatch(r"  (\w+):(u64|bool) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?",line)
   assert x,line
   name,kind,op,args,attributes=x.groups()
   assert op in ("const","call","bit.and","int.add.wrap","int.sub.wrap","int.mul.wrap","compare.eq","compare.lt","compare.le","compare.ge","bool.and","bool.or","select"),op
   ops.append((name,kind,op,args.split(",") if args else [],json.loads(attributes) if attributes else None))
  blocks[m[1]]=(fields,ops,lines[-1].strip())
 assert len(blocks)==len(found) and "start" in blocks
 return blocks

class HelperModels:
 def __init__(self):self.events=[];self.superblock=None
 def call(self,name,args):
  self.events.append(name)
  try:
   if name=="dfo_shape":return len(args[0])==model.CONTEXT and len(args[1])==model.OUTPUT
   if name=="dfo_bound":return model.bound(bytes(args[0]))
   if name=="dfo_op_state_at":return struct.unpack_from("<Q",args[0],args[1])[0]
   if name=="dfo_lookup":
    context,fd=args;fd&=0xffffffff
    if fd>=8:return MASK
    ref=struct.unpack_from("<Q",context,model.owner.STATE+32*fd+8)[0]
    return ref-1 if ref else MASK
   if name=="dfstat1_ext2_super_validate":
    self.superblock=model.metadata.admit_super(args[0]);return 0
   if name=="dfstat1_ext2_inode_get":
    return model.metadata.admit_inode(args[0],args[1],self.superblock)[0]
   if name=="dfstat1_ext2_r16":return model.metadata.u16(*args)
   if name=="dfstat1_ext2_file_size":
    image,at=args
    return model.metadata.u32(image,at+4)+(model.metadata.u32(image,at+108)<<32)
   if name=="rread1_ext2_read_preflight":
    image,at,position,count=args
    model.mapping_plan(image,self.superblock,at,position,count);return 0
   if name=="rread1_ext2_read_copy":
    image,output,at,position,count=args
    spans=model.mapping_plan(image,self.superblock,at,position,count)
    block_size=self.superblock["block_size"]
    prefix=b"".join(bytes(size) if block==0 else image[block*block_size+start:block*block_size+start+size] for block,start,size in spans)
    assert len(prefix)==count
    output[:count]=prefix;return count
   if name=="dfo_commit_cursor":
    context,index,position=args
    state=model.owner.decode(context[model.owner.STATE:model.owner.STATE+model.owner.STATE_BYTES])
    return model.owner.cursor_commit(context,state,index,position)&MASK
   if name=="control_zero_copy":return 0
   raise AssertionError("Unmodeled entry helper: "+name)
  except model.AdmissionError as error:return -error.errno&MASK

def interpret(source,image,before_context,before_output):
 blocks=parse_entry(source);helpers=HelperModels()
 context=bytearray(before_context);output=bytearray(before_output)
 label="start";arguments=[image,context,output];visited=[]
 for _ in range(40):
  assert label not in visited,"New entry must remain acyclic"
  visited.append(label)
  fields,ops,term=blocks[label];assert len(fields)==len(arguments)
  env=dict(zip((name for name,_ in fields),arguments))
  for name,kind,op,args,attributes in ops:
   v=[env[a] for a in args]
   if op=="const":value=attributes["value"]
   elif op=="call":value=helpers.call(attributes["function"],v)
   elif op=="bit.and":value=v[0]&v[1]
   elif op=="int.add.wrap":value=(v[0]+v[1])&MASK
   elif op=="int.sub.wrap":value=(v[0]-v[1])&MASK
   elif op=="int.mul.wrap":value=(v[0]*v[1])&MASK
   elif op=="compare.eq":value=v[0]==v[1]
   elif op=="compare.lt":value=v[0]<v[1]
   elif op=="compare.le":value=v[0]<=v[1]
   elif op=="compare.ge":value=v[0]>=v[1]
   elif op=="bool.and":value=v[0] and v[1]
   elif op=="bool.or":value=v[0] or v[1]
   elif op=="select":value=v[1] if v[0] else v[2]
   else:raise AssertionError(op)
   assert type(value) is (bool if kind=="bool" else int),(name,kind,type(value))
   if kind=="u64":assert 0<=value<=MASK
   env[name]=value
  m=re.fullmatch(r"ret\((\w+)\)",term)
  if m:return (env[m[1]],bytes(context),bytes(output)),dict(blocks=visited,helpers=helpers.events)
  m=re.fullmatch(r"jump (\w+)\(([^)]*)\)",term)
  if m:label,args=m.groups()
  else:
   m=re.fullmatch(r"branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)",term)
   assert m,term
   cond,yes,ya,no,na=m.groups();assert type(env[cond]) is bool
   label,args=(yes,ya) if env[cond] else (no,na)
  arguments=[env[x] for x in args.split(",")] if args else []
 raise AssertionError("New entry did not terminate")

def replace_block_term(source,label,choose):
 blocks=parse_entry(source);term=blocks[label][2]
 m=re.fullmatch(r"branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)",term);assert m
 _,yes,ya,no,na=m.groups();target,args=(yes,ya) if choose else (no,na)
 start=source.index("\nblock "+label+"(");end=source.find("\nblock ",start+1)
 if end<0:end=source.rfind("\nend\n")
 body=source[start:end];assert body.count(term)==1
 return source[:start]+body.replace(term,"jump "+target+"("+args+")")+source[end:]
class ReadSourceTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.inputs=author.read_inputs()
  cls.raw=(ROOT/author.SOURCE_REL).read_bytes();cls.source=cls.raw.decode()
  cls.functions=author.functions(cls.source);cls.entry=cls.functions[author.EXPORT]
 def test_exact_source_abi_and_public_surface(self):
  self.assertEqual(self.raw,author.derive_source(self.inputs))
  abi=json.loads((ROOT/author.ABI_REL).read_bytes())
  self.assertEqual(abi,author.abi_document(self.inputs))
  self.assertEqual(abi["exports"],[author.EXPORT]);self.assertEqual(abi["imports"],[])
  self.assertEqual(abi["parameter_codes"],[6,7,7])
  self.assertEqual(abi["request"],{"syscall_u64":0,"fd_low32":24,"opaque_user_argument_untouched":32,"count_u64":40,"pread_signed_offset_u64":48})
  self.assertEqual(abi["maximum_signed_position"],(1<<63)-1)
  self.assertFalse(abi["integration"]["dispatcher_connected"])
  self.assertEqual(author.check()["status"],"SOURCE_PASS")
 def test_all_retained_helper_bodies_and_mapping_inverses(self):
  ancestors=author.functions(self.inputs[author.OWNER].decode())
  readers=author.functions(self.inputs[author.READER].decode())
  retained=author.helper_closure(self.inputs[author.OWNER].decode())
  self.assertEqual(len(retained),29);self.assertEqual(len(self.functions),34)
  for name,body in retained.items():
   self.assertEqual(self.functions[name],body,name);self.assertEqual(body,ancestors[name])
  for old in author.MAPPING:
   body=self.functions[author.RENAMES[old]]
   for name,new in reversed(tuple(author.RENAMES.items())):
    body=body.replace("fn "+new+"(","fn "+name+"(").replace('{"function":"'+new+'"}','{"function":"'+name+'"}')
   self.assertEqual(body,readers[old],old)
  called=set(re.findall(r'"function":"([^"]+)"',self.source))
  self.assertLessEqual(called,set(self.functions))
  self.assertEqual(set(self.functions)-set(retained)-{author.RENAMES[name] for name in author.MAPPING},{author.EXPORT})
  RESULTS["complete_unchanged_owner_helpers"]=29;RESULTS["complete_mapper_inverses"]=4
 def test_unchanged_payload_capacity_and_ancestor_rejection(self):
  limits=author.parent.module_capacity(self.source)
  self.assertEqual(limits["counts"]["functions"],34)
  self.assertEqual(limits["limits"],{"functions":128,"blocks":1536,"instructions":8192})
  for name in self.inputs:
   altered=dict(self.inputs);altered[name]+=b"\n"
   with self.assertRaises(ValueError):author.derive_source(altered)
  RESULTS["ordinary_payload_capacity"]=limits
 def test_actual_entry_against_all_independent_full_root_goldens(self):
  counts=Counter();digest=hashlib.sha256();blocks=Counter();calls=Counter()
  for row in cases.selected_cases():
   expected=cases.check_case(row)
   actual,trace=interpret(self.entry,row["image"],row["context"],row["output"])
   self.assertEqual(actual,expected,row["name"])
   cases.assert_result(row,actual)
   counts[row["category"]]+=1;blocks.update(trace["blocks"]);calls.update(trace["helpers"])
   digest.update(row["name"].encode()+b"\0"+struct.pack("<Q",actual[0]))
   for raw in (row["image"],actual[1],actual[2]):digest.update(hashlib.sha256(raw).digest())
   if actual[0]==0 or actual[0]>=1<<63:
    self.assertNotIn("rread1_ext2_read_copy",trace["helpers"],row["name"])
    self.assertNotIn("dfo_commit_cursor",trace["helpers"],row["name"])
   if "rread1_ext2_read_copy" in trace["helpers"]:
    self.assertLess(trace["helpers"].index("rread1_ext2_read_preflight"),trace["helpers"].index("rread1_ext2_read_copy"))
   if model.owner.get(row["context"])==17 and len(row["context"])==model.CONTEXT:
    self.assertNotIn("dfo_commit_cursor",trace["helpers"],row["name"])
  self.assertEqual(sum(counts.values()),689)
  RESULTS["interpreted_entry_goldens"]={"cases":sum(counts.values()),"categories":dict(sorted(counts.items())),"blocks":dict(sorted(blocks.items())),"helpers":dict(sorted(calls.items())),"transcript_sha256":digest.hexdigest()}
 def test_retained_model_flows_execute_new_entry_transitions(self):
  flows=[]
  for trace in cases.lifecycle_traces():
   current=None;output=None;read_count=0
   for row in trace["steps"]:
    if current is not None:
     patched=bytearray(current);patched[:8]=row["context"][:8];patched[24:56]=row["context"][24:56]
     self.assertEqual(bytes(patched),row["context"],row["name"])
     self.assertEqual(output,row["output"],row["name"])
    if row["exported"]==author.EXPORT:
     actual,events=interpret(self.entry,row["image"],row["context"],row["output"]);read_count+=1
    else:actual=model.previous.expected(row)
    cases.assert_result(row,actual);current,output=actual[1:]
   self.assertEqual(current,trace["final_context"]);self.assertEqual(output,trace["final_output"])
   flows.append({"name":trace["name"],"new_entry_steps":read_count,"unchanged_model_setup_steps":len(trace["steps"])-read_count})
  self.assertEqual(sum(row["new_entry_steps"] for row in flows),23)
  self.assertEqual(sum(row["unchanged_model_setup_steps"] for row in flows),25)
  RESULTS["source_interpreted_continuous_flows"]=flows
 def test_entry_mutations_rejected_by_independent_goldens(self):
  fix=cases.fixture(1024)
  terminal=cases.read_case(fix,"terminal-control",position=0,count=41,generation=MASK,errno=75,category="synthetic-source-control")
  pread=cases.read_case(fix,"pread-control",position=9,count=41,nr=17,category="synthetic-source-control")
  success=cases.read_case(fix,"copy-control",position=0,count=41,category="synthetic-source-control")
  maximum=cases.read_case(fix,"count-control",position=0,count=4096,category="synthetic-source-control")
  offset_start=self.entry.index("\nblock offset_sign(");offset_end=self.entry.index("\nblock lookup(")
  offset_body=self.entry[offset_start:offset_end];self.assertEqual(offset_body.count('{"value":48}'),1)
  wrong_offset=self.entry[:offset_start]+offset_body.replace('{"value":48}','{"value":32}')+self.entry[offset_end:]
  count_start=self.entry.index("\nblock count(");count_end=self.entry.index("\nblock range(")
  count_body=self.entry[count_start:count_end];self.assertEqual(count_body.count('{"value":4096}'),1)
  wrong_count=self.entry[:count_start]+count_body.replace('{"value":4096}','{"value":4095}')+self.entry[count_end:]
  mutations=(
   ("skip-generation-admission",replace_block_term(self.entry,"generation",False),terminal),
   ("pread-commits-cursor",replace_block_term(self.entry,"copy",True),pread),
   ("pread-loads-opaque-argument",wrong_offset,pread),
   ("missing-copy",self.entry.replace('{"function":"rread1_ext2_read_copy"}','{"function":"control_zero_copy"}'),success),
   ("wrong-full-width-count-bound",wrong_count,maximum))
  for name,source,row in mutations:
   self.assertNotEqual(source,self.entry,name)
   actual,_=interpret(source,row["image"],row["context"],row["output"])
   self.assertNotEqual(actual,cases.check_case(row),name)
   with self.assertRaises(AssertionError):cases.assert_result(row,actual)
  RESULTS["synthetic_source_mutation_controls"]=[name for name,_,_ in mutations]
 def test_empty_and_eof_entry_never_calls_image_helpers(self):
  total=0
  for row in cases.selected_cases():
   if row["category"] not in ("empty-without-image-admission","empty-file"):continue
   actual,trace=interpret(self.entry,row["image"],row["context"],row["output"])
   cases.assert_result(row,actual)
   self.assertFalse(any(name.startswith(("dfstat1_","rread1_")) for name in trace["helpers"]))
   total+=1
  self.assertEqual(total,18);RESULTS["no_image_helper_cases"]=total

def main():
 suite=unittest.defaultTestLoader.loadTestsFromTestCase(ReadSourceTests)
 result=unittest.TextTestRunner(verbosity=2).run(suite)
 print(json.dumps({"schema":"heptakernel.regular-read-source-entry-checks.v1","status":"PASS" if result.wasSuccessful() else "FAIL","tests":result.testsRun,"failures":len(result.failures),"errors":len(result.errors),"results":RESULTS,"new_hia_compilers":0,"new_gate_calls":0,"new_native_calls":0,"new_guests":0,"helper_scope":"Python seams for 33 unchanged private HIA bodies; actual new entry IR interpreted"},sort_keys=True))
 if not result.wasSuccessful():raise SystemExit(1)
if __name__=="__main__":main()
