#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure contracts and semantic rejection controls over actual saved captures."""
from __future__ import annotations
import argparse,copy,json,sys,unittest
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_owned_path_capture_v1_reference as model
import ext2_owned_path_capture_v1_memory as memory
import ext2_owned_path_capture_v1_build as build
import run_ext2_owned_path_capture_v1_native as native
import author_ext2_owned_path_capture_v1 as author
host=model.host
MASK=model.MASK

def artificial_map(raw,layout="end"):
 data_bytes,offset=memory.geometry(len(raw),layout);base=0x10000000;data=base+4096
 payload=bytearray((i*73+19)&255 for i in range(data_bytes));payload[offset:offset+len(raw)]=raw
 lines=[f"{base:x}-{data:x} ---p 00000000 00:00 0",
  f"{data:x}-{data+data_bytes:x} r--p 00000000 00:00 0",
  f"{data+data_bytes:x}-{data+data_bytes+4096:x} ---p 00000000 00:00 0"]
 return dict(name="pure",layout=layout,allocation_base=hex(base),allocation_bytes=data_bytes+8192,
  data_begin=hex(data),data_bytes=data_bytes,source_address=hex(data+offset),source_bytes=len(raw),source_offset=offset,
  source_sha256=host.sha(raw),complete_readable_pages_sha256=host.sha(payload),
  guards=dict(before=[hex(base),4096],after=[hex(data+data_bytes),4096]),
  mprotect_calls=[dict(address=hex(base),bytes=4096,protection=0,result=0,errno=0),
   dict(address=hex(data),bytes=data_bytes,protection=1,result=0,errno=0),
   dict(address=hex(data+data_bytes),bytes=4096,protection=0,result=0,errno=0)],
  maps_before=lines,scan_page_count=(1+((data+offset)%4096+min(len(raw),4096)-1)//4096) if raw else 0,
  source_end_at_guard=data+offset+len(raw)==data+data_bytes,root_fully_readable=True,readonly_during_subject=True,
  maps_after=list(lines),complete_readable_pages_after_sha256=host.sha(payload),source_after_sha256=host.sha(raw),
  mapping_held_through_return=True,complete_readable_pages_unchanged=True,closed_after_return=True)


def interpret_caller(text,case):
 """Pure abstract execution of the new caller text; no buffer dereference."""
 import re
 rows=author.functions(text.encode());functions={}
 for name,raw in rows.items():
  source=raw.decode()
  entry=re.search(r" entry\((\w+)\)",source).group(1)
  blocks={}
  for match in re.finditer(r"^block (\w+)\(([^)]*)\)\n(.*?)(?=^block |^end\n)",source,re.M|re.S):
   params=[item.split(":")[0] for item in match[2].split(",") if item]
   blocks[match[1]]=(params,match[3].splitlines())
  functions[name]=(entry,blocks)
 image=("image",0,65536,False)
 workspace=("workspace",0,case.get("workspace",model.TOTAL),True)
 source=("source",0,4096,False)
 context=("workspace",0,model.BASE,True);path=("workspace",model.BASE,4096,False)
 capture=("workspace",model.BASE,4096,True)
 calls=[]
 def external(name,args):
  if name==author.PREFLIGHT:
   assert args==[image,context,path];result=case["preflight"]
  elif name==author.CAPTURE:
   assert args==[source,capture];result=case["capture"]
  elif name=="top_prepare_v1":
   assert args==[image,context,path];result=case["plan"]
  elif name=="dfo_op_state_at":
   assert args==[context,40];result=case["flags"]
  elif name in ("top_dir_open_explicit_v1","top_regular_open_explicit_v1"):
   assert args==[image,context,case["plan"]&0xffffffff,case["flags"]]
   result=case["published"]
  else:raise AssertionError(("Unknown pure callback",name))
  assert type(result) is int and 0<=result<=MASK
  calls.append((name,result));return result
 def run(name,arguments):
  if name not in functions:return external(name,arguments)
  block,blocks=functions[name];incoming=arguments;loans={}
  for _step in range(100):
   params,lines=blocks[block]
   assert len(params)==len(incoming)
   values=dict(zip(params,incoming,strict=True))
   def arguments_for(raw):return [values[item] for item in raw.split(",") if item]
   moved=False
   for line in lines:
    stripped=line.strip()
    if stripped.startswith("ret("):
     assert not loans
     match=re.fullmatch(r"ret\((\w+)\)",stripped);assert match
     result=values[match[1]];assert type(result) is int and 0<=result<=MASK
     return result
    if stripped.startswith("branch "):
     assert not loans
     match=re.fullmatch(r"branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)",stripped);assert match
     condition=values[match[1]];assert type(condition) is bool
     block,raw=(match[2],match[3]) if condition else (match[4],match[5])
     incoming=arguments_for(raw);moved=True;break
    if stripped.startswith("jump "):
     assert not loans
     match=re.fullmatch(r"jump (\w+)\(([^)]*)\)",stripped);assert match
     block=match[1];incoming=arguments_for(match[2]);moved=True;break
    match=re.fullmatch(r"(?:(\w+):(\w+)|_) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?",stripped);assert match,stripped
    target,typ,op,raw,metadata=match.groups()
    args=arguments_for(raw);meta=json.loads(metadata) if metadata else {}
    if op=="const":result=meta["value"]
    elif op=="call":result=run(meta["function"],args)
    elif op=="buffer.len":result=args[0][2]
    elif op=="compare.eq":result=args[0]==args[1]
    elif op=="compare.lt":result=args[0]<args[1]
    elif op=="bit.and":result=args[0]&args[1]
    elif op=="int.shr.checked":
     assert 0<=args[1]<64;result=args[0]>>args[1]
    elif op in ("borrow.mut_range","borrow.read_range"):
     parent,offset,size=args
     assert 0<=offset<=parent[2] and 0<=size<=parent[2]-offset
     mutable=op=="borrow.mut_range"
     assert not mutable or parent[3]
     result=(parent[0],parent[1]+offset,size,mutable)
     for other in loans.values():
      if result[0]==other[0] and (result[3] or other[3]):
       assert result[1]+result[2]<=other[1] or other[1]+other[2]<=result[1]
     loans[target]=result
    elif op=="loan.end":
     assert raw in loans and loans.pop(raw)==args[0]
     continue
    else:raise AssertionError(("Unsupported pure opcode",op))
    assert target and target not in values
    values[target]=result
   assert moved,("No terminal",name,block)
  raise AssertionError("Pure control-flow bound exceeded")
 result=run(author.CALLER,[image,workspace,source])
 return result,calls

def control_flow_cases():
 base=dict(workspace=model.TOTAL,preflight=0,capture=7,plan=(2<<32)|5,
  flags=(1<<32)|0x80000,published=3)
 rows=[dict(base)]
 rows.extend(dict(base,workspace=model.TOTAL-1) for _ in range(1))
 rows.extend(dict(base,preflight=value) for value in (1,1<<32,(-5)&MASK))
 rows.extend(dict(base,capture=value) for value in (4096,1<<32,(-14)&MASK))
 rows.extend(dict(base,plan=value) for value in (1<<63,MASK,(-2)&MASK))
 rows.extend(dict(base,capture=length,plan=plan,published=result)
  for length,plan,result in ((0,(2<<32)|5,0),(4095,(3<<32)|2,7),
   (8,(3<<32)|7,1<<32),(8,(2<<32)|4,(-5)&MASK)))
 return tuple(rows)

def expected_control_flow(case):
 calls=[]
 if case["workspace"]!=model.TOTAL:return (-22)&MASK,calls
 calls.append((author.PREFLIGHT,case["preflight"]))
 if case["preflight"]!=0:return case["preflight"],calls
 calls.append((author.CAPTURE,case["capture"]))
 if case["capture"]>=4096:return case["capture"],calls
 calls.append(("top_prepare_v1",case["plan"]))
 if case["plan"]>=1<<63:return case["plan"],calls
 calls.append(("dfo_op_state_at",case["flags"]))
 target="top_dir_open_explicit_v1" if case["plan"]>>32==2 else "top_regular_open_explicit_v1"
 calls.append((target,case["published"]))
 return case["published"],calls

def check_control_flows(text):
 author.unique_ssa_definitions(text.encode())
 for case in control_flow_cases():
  assert interpret_caller(text,case)==expected_control_flow(case),case
 return len(control_flow_cases())


class Contracts(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.rows={r["name"]:r for r in model.reference_only_trace(model.specs()[0])}
  cls.retained={r["name"]:r for r in model.trace(model.specs()[0])}
 def test_01_all_original_functions_preserved(self):
  contract=author.check();old=author.functions((ROOT/author.ORIGINAL).read_bytes())
  fresh=author.functions((ROOT/author.PREFLIGHT_SOURCE).read_bytes())
  self.assertEqual(len(old),53);self.assertEqual(len(fresh),54)
  self.assertTrue(all(fresh[k]==v for k,v in old.items()))
  self.assertTrue(contract["source_lineage"]["full_original_inverse_equal"])
 def test_02_readonly_preflight_prefix(self):
  extra=author.functions((ROOT/author.PREFLIGHT_SOURCE).read_bytes())[author.PREFLIGHT]
  self.assertNotIn(b"buffer.store",extra);self.assertNotIn(b'top_capture_v1',extra)
  self.assertIn(b'function":"dfo_op_allocate"',extra)
  self.assertLess(extra.index(b'block number('),extra.index(b'block flags('))
  self.assertLess(extra.index(b'block capacity('),extra.index(b'block capture('))
 def test_03_closed_graph(self):
  spec=build.composition(build.LINK_ORDER)
  self.assertEqual((spec["objects"],spec["records"],spec["relocations"],spec["export_count"]),(12,46,17,29))
  self.assertEqual(build.ROLE_RECORDS["capture"][0],[author.CAPTURE,2,[6,7],1,14,4,0,1])
  self.assertEqual(build.ROLE_RECORDS["openat"][1],[author.PREFLIGHT,2,[6,7,6],1,10,6,0,1])
 def test_04_subborrow_lifetimes_and328pages(self):
  source=(ROOT/author.CALLER_SOURCE).read_text()
  first=source.index('function":"native_ext2_typed_openat_string_preflight_v1"')
  self.assertLess(first,source.index("_ = loan.end(path)",first))
  self.assertLess(source.index("_ = loan.end(context)",first),source.index("block capture(",first))
  self.assertEqual(author.WORKSPACE_BYTES,author.CONTEXT_BYTES+4096)
  self.assertEqual((author.WORKSPACE_BYTES+4095)//4096,328)
  self.assertEqual(author.WORKSPACE_BYTES-327*4096,896)
  self.assertEqual(source.count('function":"native_ext2_typed_openat_string_v1"'),0)
  self.assertEqual(source.count('function":"top_prepare_v1"'),1)
  self.assertEqual(source.count('function":"top_dir_open_explicit_v1"'),1)
  self.assertEqual(source.count('function":"top_regular_open_explicit_v1"'),1)
 def test_05_literal_short_fault(self):
  target=b"U"*4096
  self.assertEqual(model.capture(b"abc",target),(-14&MASK,target,"readable-prefix"))
 def test_06_literal_long(self):
  target=b"R"*4096
  self.assertEqual(model.capture(b"x"*4096+b"\0",target),(-36&MASK,target,"name-limit"))
 def test_07_empty_capture_is_not_empty_open(self):
  target=b"R"*4096
  self.assertEqual(model.capture(b"\0",target),(0,b"\0"+target[1:],"captured"))
  row=self.rows["empty-captured-path"]
  self.assertEqual(row["expected_result"],-2&MASK);self.assertTrue(row["fact"]["capture_performed"])
 def test_08_no_padding(self):
  target=bytes(range(256))*16
  result,after,_=model.capture(b"abc\0ignored",target)
  self.assertEqual(result,3);self.assertEqual(after,b"abc\0"+target[4:])
 def test_09_shape_precedes_scan(self):
  for source in (b"",b"\0",b"x"*4096):
   self.assertEqual(model.capture(source,b"R"*4095),(-22&MASK,b"R"*4095,"destination-shape"))
 def test_10_maximum_name(self):
  target=b"K"*4096
  self.assertEqual(model.capture(b"x"*4095+b"\0",target)[:2],(4095,b"x"*4095+b"\0"))
 def test_11_binary_path(self):
  target=b"K"*4096
  self.assertEqual(model.capture(b"\xff\xfe\0ignored",target)[:2],(2,b"\xff\xfe\0"+target[3:]))
 def test_12_matrix_counts(self):
  summary=model.summary()
  self.assertEqual(summary["capture_cases"],48);self.assertEqual(summary["filesystem_calls"],231)
  self.assertEqual(summary["expected_calls"],279);self.assertEqual(sum(summary["entries"].values()),279)
 def test_13_full_u64_number(self):
  row=self.rows["full-u64-number-before-capture"]
  self.assertEqual(row["expected_result"],-38&MASK);self.assertGreater(row["expected_result"],1<<32)
  self.assertEqual(row["inputs"],row["expected_after"])
 def test_14_flags_before_capture(self):
  for name in ("flags-before-capture","flags-before-fd-full"):
   row=self.rows[name];self.assertEqual(row["expected_result"],-95&MASK)
   self.assertEqual(row["inputs"],row["expected_after"]);self.assertFalse(row["fact"]["capture_performed"])
 def test_15_capacity_precedes_capture(self):
  for name in ("fd-full-before-source-fault","fd-full-before-empty","fd-full-before-name-limit"):
   row=self.rows[name];self.assertEqual(row["expected_result"],-24&MASK)
   self.assertEqual(row["inputs"],row["expected_after"]);self.assertFalse(row["fact"]["capture_performed"])
 def test_16_capture_then_component_refusal(self):
  row=self.rows["captured-overlong-component"]
  self.assertEqual(row["expected_result"],-36&MASK);self.assertTrue(row["fact"]["capture_performed"])
  self.assertEqual(row["inputs"][1][:model.BASE],row["expected_after"][1][:model.BASE])
  self.assertNotEqual(row["inputs"][1][model.BASE:],row["expected_after"][1][model.BASE:])
 def test_17_parent_fd_generation_and_cursor(self):
  opened=self.rows["capture-real-parent-relative"];self.assertEqual(opened["descriptors_after"][0]["inode"],5)
  shared=self.rows["read-shared-file-cursor"]["descriptors_after"]
  self.assertEqual(shared[0]["cursor"],12);self.assertEqual(shared[2]["cursor"],12)
  reused=self.rows["reopen-relative-fd-reuse"]
  old=model.descriptors(reused["inputs"][1])[0];new=reused["descriptors_after"][0]
  self.assertGreater(new["fd_generation"],old["fd_generation"]);self.assertEqual(new["cursor"],0)
  self.assertFalse(any(r["live"] for r in self.rows["final-closed-read"]["descriptors_after"]))
 def test_18_cross_page_layout(self):
  for n in (6,65,4096):
   data,offset=memory.geometry(n,"cross")
   self.assertEqual(offset,4093);self.assertEqual(data,8192)
   self.assertGreater(offset+n,4096)
 def test_19_memory_receipt_and_refusals(self):
  raw=b"abc\0";receipt=artificial_map(raw)
  memory.verify_source(receipt,raw,"pure","end")
  variants=[]
  for key,value in (("source_bytes",3),("source_offset",0),("readonly_during_subject",1),
    ("mapping_held_through_return",False),("complete_readable_pages_after_sha256","0"*64),
    ("closed_after_return",False),("source_end_at_guard",False)):
   item=copy.deepcopy(receipt);item[key]=value;variants.append(item)
  for field in ("maps_before","maps_after"):
   item=copy.deepcopy(receipt);item[field][1]=item[field][1].replace("r--p","rw-p");variants.append(item)
   item=copy.deepcopy(receipt);item[field][0]=item[field][0].replace("---p","r--p");variants.append(item)
  for item in variants:
   with self.assertRaises(AssertionError):memory.verify_source(item,raw,"pure","end")
 def test_20_original_gate_and_guard_not_changed(self):
  path=ROOT/"tests/ext2_typed_openat_v1_host_support.py"
  self.assertEqual(host.sha(path.read_bytes()),"21c12a709d34f49f2103815e7e5409ebac51d3bedafd25156cc22edeb810ff6b")
  self.assertIs(host.ExecutionAudit.event.__globals__,vars(host))
  self.assertIn("os.posix_spawn",path.read_text())
 def test_21_whole_source_binding(self):
  value=build.source_binding();self.assertTrue(value["original_openat_complete_functions_preserved"])
  self.assertEqual(len(value["preserved_verifier_functions"]),13)
 def test_22_source_after_first_nul_not_copied(self):
  row=next(r for r in model.capture_cases() if r["name"]=="first-nul-only")
  self.assertEqual(row["expected_result"],5)
  self.assertEqual(row["expected_after"][6:],row["destination"][6:])


 def test_23_preflight_has_no_unreachable_error_block(self):
  extra=author.functions((ROOT/author.PREFLIGHT_SOURCE).read_bytes())[author.PREFLIGHT]
  graph=author.reachable_blocks(extra)
  self.assertEqual(set(graph["blocks"]),set(graph["reachable"]))
  self.assertNotIn("empty",graph["blocks"])
  broken=extra[:-4]+b'block extra()\n  extra_value:u64 = const() {"value":0}\n  ret(extra_value)\nend\n'
  counter=author.reachable_blocks(broken)
  self.assertNotEqual(set(counter["blocks"]),set(counter["reachable"]))
 def test_24_retains_all231_complete_filesystem_states(self):
  summary=model.summary();binding=summary["retained_lifecycle"]
  self.assertEqual((binding["original_calls"],binding["original_steps_per_flow"]),(231,77))
  for name in ("original_105_prefix_preserved","all_231_results_exact",
    "complete_image_context_output_exact","all_fd_ofd_rows_exact",
    "all_original_cases_and_order_preserved"):
   self.assertIs(binding[name],True)
  self.assertEqual(summary["entries"],{model.CAPTURE:48,model.INIT:3,model.OPENAT:69,model.DISPATCH:159})
  self.assertEqual([r["name"] for r in model.plan()],[r["name"] for r in model.life.plan()])
 def test_25_caller_path_writes_replaced_by_real_capture(self):
  changed=self.retained["parent-empty-capture-refused"]
  self.assertEqual(changed["expected_result"],-2&MASK)
  self.assertTrue(changed["fact"]["capture_performed"])
  self.assertEqual(changed["expected_after"][1][model.BASE],0)
  missing=self.retained["parent-no-nul-refused"]
  self.assertFalse(missing["fact"]["capture_performed"])
  self.assertEqual(missing["inputs"],missing["expected_after"])
  for row in self.retained.values():
   self.assertTrue(row["fact"]["retained_lifecycle"]["complete_image_context_output_exact"])
   self.assertTrue(all(root==1 for root,offset,raw in model.patches(row)))



 def test_26_unique_function_local_ssa_and_exact_alpha_renaming(self):
  contract=author.check()
  self.assertTrue(contract["prior_r3_caller_alpha_renaming"]["complete_inverse_byte_identity"])
  for rows in contract["unique_ssa_definitions"].values():
   self.assertTrue(all(row["unique_names"] is True for row in rows.values()))
  original=author.PRIOR_R3_CALLER_TEXT
  for now,old in (
   ("workspace_bytes:usize = buffer.len(workspace)","bytes:usize = buffer.len(workspace)"),
   ("compare.eq(workspace_bytes,required)","compare.eq(bytes,required)"),
   ('preflight_zero:u64 = const() {"value":0}','zero:u64 = const() {"value":0}'),
   ("compare.eq(status,preflight_zero)","compare.eq(status,zero)")):
   original=original.replace(now,old,1)
  with self.assertRaises(AssertionError):author.unique_ssa_definitions(original.encode())


 def test_27_helper_export_correspondence(self):
  contract=author.check();binding=contract["helper_composition"]
  self.assertTrue(binding["single_native_entry"])
  self.assertFalse(binding["host_sequence"]);self.assertFalse(binding["private_offset_calls"])
  old=author.functions((ROOT/author.ORIGINAL).read_bytes())
  for name,row in binding["helper_exports"].items():
   self.assertEqual((row["bytes"],row["sha256"]),(len(old[name]),host.sha(old[name])))
  self.assertEqual(set(binding["helper_exports"]),set(author.HELPERS))
  self.assertEqual(build.ROLE_RECORDS["openat"][2:6],[
   ["top_prepare_v1",2,[6,7,6],1,10,6,0,1],["dfo_op_state_at",2,[7,1],1,10,3,0,1],
   ["top_dir_open_explicit_v1",2,[6,7,1,1],1,14,6,0,1],
   ["top_regular_open_explicit_v1",2,[6,7,1,1],1,14,6,0,1]])
 def test_28_actual_caller_text_full_u64_stage_controls(self):
  self.assertEqual(check_control_flows(author.CALLER_TEXT),15)
 def test_29_guard_and_result_counterexamples_are_rejected(self):
  original=author.CALLER_TEXT;variants=[]
  variants.append(original.replace(
   "  branch ready resolve(image,workspace) returned(status)",
   "  jump resolve(image,workspace)",1))
  prepare=author.functions(original.encode())["owned_span_prepare"].decode()
  changed=prepare.replace("  ret(returned_status)",
   '  returned_mask:u64 = const() {"value":4294967295}\n'
   '  returned_low:u64 = bit.and(returned_status,returned_mask)\n  ret(returned_low)',1)
  variants.append(original.replace(prepare,changed,1))
  variants.append(original.replace("  resolved:bool = compare.lt(plan,limit)",
   '  error_mask:u64 = const() {"value":4294967295}\n'
   '  error_low:u64 = bit.and(plan,error_mask)\n  resolved:bool = compare.lt(error_low,limit)',1))
  variants.append(original.replace("compare.eq(kind,two)","compare.eq(inode,two)",1))
  variants.append(original.replace('flags_at:u64 = const() {"value":40}',
   'flags_at:u64 = const() {"value":32}',1))
  variants.append(original.replace("  ret(published)",
   '  ignored_result:u64 = const() {"value":0}\n  ret(ignored_result)',1))
  variants.append(original.replace("  _ = loan.end(context)\n","",1))
  self.assertEqual(len(variants),7)
  for index,text in enumerate(variants):
   with self.subTest(index=index):
    with self.assertRaises((AssertionError,KeyError,TypeError,ValueError)):
     check_control_flows(text)

def actual_controls(path,output):
 original=host.read_json(path);native.verify_original(original);host.verify_artifacts(original)
 output=host.fresh_output(output,Path(path).parent,Path(original["graph_report"]["path"]).parent)
 store=host.Store(output,create=True);old_store=host.Store(original["output"])
 wanted={("capture","nul-64-end"),("capture","missing-4095"),("capture","first-nul-only"),
  ("owned-path-1024","parent-through-nested-alias"),("owned-path-1024","parent-read-shared"),
  ("owned-path-1024","parent-empty-capture-refused"),("owned-path-1024","parent-no-nul-refused")}
 observed={}
 with (Path(original["output"])/"observations.jsonl").open() as f:
  while line:=f.readline():
   row=json.loads(line);key=(row["flow"],row["name"])
   if key in wanted:observed[key]=row
 expected={("capture",row["name"]):("capture",row) for row in model.capture_cases() if ("capture",row["name"]) in wanted}
 for row in model.trace(model.specs()[0]):
  key=(row["flow"],row["name"])
  if key in wanted:expected[key]=("filesystem",row)
 assert set(observed)==set(expected)==wanted
 for row in observed.values():
  for field in ("caller_before","before","after"):row[field]=[store.put(old_store.get(item)) for item in row[field]]
 for key,row in observed.items():
  kind,step=expected[key];native.verify_observation(row,kind,step,row["sequence"],store)
 controls=[]
 def rejected(label,key,mutate):
  row=copy.deepcopy(observed[key]);original_sequence=row["sequence"];mutate(row)
  kind,step=expected[key];error=None
  try:native.verify_observation(row,kind,step,original_sequence,store)
  except (AssertionError,ValueError,KeyError,TypeError) as failure:error=repr(failure)
  assert error is not None,("Semantic corruption admitted",label)
  controls.append(dict(name=label,status="REJECTED",error=error,artifact_ids_rebound=True))
 def byte(field,index,offset):
  def change(row):
   body=bytearray(store.get(row[field][index]));body[offset]^=1
   row[field][index]=store.put(bytes(body))
  return change
 a=("capture","nul-64-end");fault=("capture","missing-4095");suffix=("capture","first-nul-only")
 parent=("owned-path-1024","parent-through-nested-alias");shared=("owned-path-1024","parent-read-shared")
 refusal=("owned-path-1024","parent-empty-capture-refused");full=("owned-path-1024","parent-no-nul-refused")
 rejected("capture-prefix-changed",a,byte("after",1,2))
 rejected("capture-nul-not-written",a,byte("after",1,64))
 rejected("capture-tail-overwritten",a,byte("after",1,65))
 rejected("fault-partial-store",fault,byte("after",1,0))
 rejected("source-written",suffix,byte("after",0,7))
 rejected("high32-negative-truncated",fault,lambda r:r.update(actual_result=str(int(r["actual_result"])&0xffffffff)))
 rejected("reported-readonly-source-writable",a,lambda r:r["source"]["maps_after"].__setitem__(1,r["source"]["maps_after"][1].replace("r--p","rw-p")))
 rejected("missing-guard-after",a,lambda r:r["source"]["maps_before"].__setitem__(-1,r["source"]["maps_before"][-1].replace("---p","r--p")))
 rejected("mprotect-call-result",a,lambda r:r["source"]["mprotect_calls"][1].update(result=-1))
 rejected("source-lifetime-shortened",a,lambda r:r["source"].update(mapping_held_through_return=False))
 rejected("borrow-context-overlap",parent,lambda r:r["subborrows"]["capture"].__setitem__(0,r["subborrows"]["context"][0]))
 rejected("workspace-declared-extent",parent,lambda r:r["arguments"].__setitem__(3,model.TOTAL-1))
 rejected("owner-state-changed",parent,byte("after",1,model.owner.STATE))
 rejected("shared-state-changed",shared,byte("after",1,model.owner.STATE+model.owner.STATE_BYTES//2))
 rejected("refusal-stale-capture",refusal,byte("after",1,model.BASE))
 rejected("no-nul-refusal-wrote-capture",full,byte("after",1,model.BASE))
 rejected("no-nul-refusal-wrote-context",full,byte("after",1,model.owner.ROWS))
 rejected("call-count-relabelled",parent,lambda r:r.update(sequence=r["sequence"]+1))
 rejected("provider-return-forged",parent,lambda r:r.update(actual_result="7"))
 rejected("loaded-text-not-checked",parent,lambda r:r.update(complete_text_checked=False))
 assert len(controls)==20
 result=dict(schema="heptakernel.ext2-owned-path-capture-v1-controls.v1",status="PASS",
  original_report=host.identity(path),controls=controls,control_count=len(controls),
  real_saved_observations_used=True,original_report_and_artifacts_unchanged=True,
  new_subject_calls=0,new_hia_compiles=0,new_gate_calls=0,new_library_requests=0,new_memory_protection_calls=0)
 host.verify_artifacts(original);host.save(output/"report.json",result)
 print(json.dumps(dict(status="PASS",controls=len(controls),new_subject_calls=0),sort_keys=True))
 return result

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("--native-report");p.add_argument("--controls-output")
 args=p.parse_args()
 if args.native_report:
  assert args.controls_output;actual_controls(Path(args.native_report).resolve(),args.controls_output)
 else:
  assert not args.controls_output
  result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Contracts))
  if not result.wasSuccessful():raise SystemExit(1)
if __name__=="__main__":main()
