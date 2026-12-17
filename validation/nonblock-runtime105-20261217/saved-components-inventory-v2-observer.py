import ast,copy,hashlib,json,struct,sys,tempfile,types
from pathlib import Path
p=json.load(sys.stdin)
def blob(s):
 raw=s.encode();return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
assert blob(p["helper"])==p["helper_blob"]
assert blob(p["old_helper"])=="043ba575100caf032a314ceaf4d7786b4414ff97"
assert p["helper"].count(p["helper_addition"])==1
assert p["helper"].replace(p["helper_addition"],"")==p["old_helper"]
compile(ast.parse(p["old_helper"]),"original-saved-helper.py","exec",dont_inherit=True,optimize=0)
assert blob(p["new_transport"])==p["new_transport_blob"]
assert blob(p["old_transport"])=="60fe9e9f388ea9b84376455b0a9e08dbb2a439de"
assert blob(p["final_checker"])=="1c48e3ffb1fd9d72ff00d4da1b3bccd002c8c78a"
final_tree=ast.parse(p["final_checker"],filename="root-full-qualification.py")
compile(final_tree,"root-full-qualification.py","exec",dont_inherit=True,optimize=0)
trees=[ast.parse(p[k],filename=k+".py") for k in ("helper","old_transport","new_transport")]
for name,tree in zip(("helper","old_transport","new_transport"),trees):
 compile(tree,name+".py","exec",dont_inherit=True,optimize=0)
before,after=trees[1],copy.deepcopy(trees[2]);removals=dict(command_fields=0,final_readback_loops=0,report_flags=0)
class Restore(ast.NodeTransformer):
 def visit_Call(self,node):
  self.generic_visit(node)
  if isinstance(node.func,ast.Name) and node.func.id=="dict":
   keys={k.arg for k in node.keywords}
   if keys=={"argv","returncode","stdout","stderr"}:
    node.keywords=[k for k in node.keywords if k.arg not in ("stdout","stderr")]
    removals["command_fields"]+=2
  if isinstance(node.func,ast.Attribute) and node.func.attr=="update":
   found=[k for k in node.keywords if k.arg=="historical_command_log_identity_bound"]
   if found:
    assert len(found)==1 and isinstance(found[0].value,ast.Constant) and found[0].value.value is True
    node.keywords=[k for k in node.keywords if k.arg!="historical_command_log_identity_bound"]
    removals["report_flags"]+=1
  return node
 def visit_For(self,node):
  if isinstance(node.iter,ast.Call) and isinstance(node.iter.func,ast.Name) and node.iter.func.id=="enumerate" and len(node.iter.args)==1 and isinstance(node.iter.args[0],ast.Name) and node.iter.args[0].id=="commands":
   assert len(node.body)==2 and all(isinstance(x,ast.Assert) for x in node.body)
   text=ast.get_source_segment(p["new_transport"],node)
   assert "item['stdout']==identity(output/f'command-{index}.stdout')" in text
   assert "item['stderr']==identity(output/f'command-{index}.stderr')" in text
   removals["final_readback_loops"]+=1
   return None
  return self.generic_visit(node)
after=Restore().visit(after)
assert ast.dump(before,include_attributes=False)==ast.dump(after,include_attributes=False)
assert removals==dict(command_fields=2,final_readback_loops=1,report_flags=1)
original_assertions=sum(isinstance(n,ast.Assert) for n in ast.walk(before))
new_assertions=sum(isinstance(n,ast.Assert) for n in ast.walk(trees[2]))
assert new_assertions==original_assertions+2
for n in ast.walk(trees[0]):
 if isinstance(n,ast.Call):
  assert not (isinstance(n.func,ast.Name) and n.func.id in ("exec","eval","compile"))
  assert not (isinstance(n.func,ast.Attribute) and n.func.attr in ("CDLL","PyDLL","Popen","run","system"))
producer_ns={}
allowed={"MASK","GUARD","REGISTERS","SENTINELS","BEGIN_REFUSALS","BRIDGE_RESULTS","END_RESULTS"}
nodes=[n for n in trees[1].body if (isinstance(n,ast.Assign) and all(isinstance(t,ast.Name) and t.id in allowed for t in n.targets)) or (isinstance(n,ast.FunctionDef) and n.name=="cases")]
exec(compile(ast.Module(body=nodes,type_ignores=[]),"actual-producer-pure-cases.py","exec"),producer_ns)
cases=list(producer_ns["cases"]());assert len(cases)==140
controls=[]
with tempfile.TemporaryDirectory(prefix="heptakernel-nonblock-saved-readback-") as temp:
 root=Path(temp).resolve();(root/"tools").mkdir();(root/"tests").mkdir()
 hp=root/"tools/check_disk_init_nonblock_saved_components.py";hp.write_text(p["helper"])
 tp=root/"tests/test_disk_init_nonblock_transport.py";tp.write_text(p["new_transport"])
 bp=root/"tests/test_disk_init_nonblock_runtime_binding.py";bp.write_text(p["binding_source"])
 ns={"__file__":str(hp),"__name__":"saved_components_under_test"}
 exec(compile(trees[0],str(hp),"exec"),ns)
 old_ns={"__file__":str(hp),"__name__":"original_saved_components_under_test"}
 exec(compile(p["old_helper"],str(hp),"exec"),old_ns)
 identity,read_json=ns["_identity"],ns["_json"]
 def write(path,value):
  path=Path(path);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
 def elf(text=b"\xc3",kind=1):
  names=b"\0.text\0.shstrtab\0";code_at=64+3*64;names_at=code_at+len(text)
  raw=bytearray(names_at+len(names));raw[:16]=b"\x7fELF\x02\x01\x01"+bytes(9)
  struct.pack_into("<HHIQQQIHHHHHH",raw,16,kind,62,1,0,0,64,0,64,0,0,64,3,2)
  struct.pack_into("<IIQQQQIIQQ",raw,64+64,1,1,6,0x1000,code_at,len(text),0,0,16,0)
  struct.pack_into("<IIQQQQIIQQ",raw,64+128,7,3,0,0,names_at,len(names),0,0,1,0)
  raw[code_at:code_at+len(text)]=text;raw[names_at:]=names
  return bytes(raw)
 assert ns["_elf_text"](elf())==b"\xc3"
 runtime_dir=root/"runtime";runtime_dir.mkdir()
 for key in ("linked","image"):(runtime_dir/(key+".elf")).write_bytes(elf(kind=2))
 raw_objects=[]
 for i in range(105):
  path=runtime_dir/("native-"+str(i)+".o");path.write_bytes(elf(bytes([0x90,i%256])))
  raw_objects.append(dict(object=identity(path)))
 objdump=root/"objdump";objdump.write_bytes(b"UNEXECUTED SYNTHETIC TOOL")
 decoder=identity(objdump);interpreter=identity(Path(sys.executable).resolve())
 proof=dict(schema="heptakernel.disk-init-nonblock-syscall-exit-stack-proof.v1",status="PASS",
  complete105_authenticated=True,original104_prefix_reused_without_count_relaxation=True,
  maximum_stack_bytes=100,required_stack_bytes=4396,complete_raw_object_binding=raw_objects,
  decoder=decoder,interpreter=interpreter,tls_graph={"synthetic":1},get_graph={"synthetic":2},
  stop_binding={"synthetic":3},initial_stack_bytes=224,bridge_transitive_bound_bytes=10,
  publisher_transitive_bound_bytes=11,observer_transitive_bound_bytes=12,finish_transitive_bound_bytes=13,
  expected_stop_kind="synthetic-stop",fatal_path_kind="synthetic-stop")
 for name in ("exit","callback","finish","tls"):
  proof["expected_"+name+"_kind"]=proof["actual_"+name+"_kind"]="synthetic-"+name
 callback=dict(root_bytes=[160,122880],begin_status_bits=64,bridge_status_bits=32,end_status_bits=64)
 built=dict(schema="heptakernel.disk-init-nonblock-runtime-build.v1",status="BUILT",runtime_qualified=False,
  native_linked_object_count=105,native=dict(linked_object_count=105),syscall_exit_stack_proof=proof,
  executable={key:identity(runtime_dir/(key+".elf")) for key in ("linked","image")},
  native_nonblock_callback_binding=callback)
 runtime_path=runtime_dir/"report.json";write(runtime_path,built);runtime_id=identity(runtime_path)
 boutput=root/"binding";boutput.mkdir();source_name="tests/test_disk_init_nonblock_runtime_binding.py"
 snapshot=boutput/"inputs"/source_name;snapshot.parent.mkdir(parents=True);snapshot.write_bytes(bp.read_bytes())
 write(boutput/"proof.json",proof)
 controls_rows=[];names=["preserved-"+str(i).zfill(3) for i in range(179)]+ns["_nonblock_names"]()
 stages=["complete_proof"]*179+["nonblock_callback"]*21+["nonblock_physical"]*6+["nonblock_inventory"]*7+["nonblock_policy"]*5+["nonblock_graph"]*5
 for i,(name,stage) in enumerate(zip(names,stages)):
  directory=boutput/name;directory.mkdir()
  row=dict(name=name,status="REJECT",stage=stage,reason="synthetic saved refusal only",
    changed_images_executed=0,guest_executions=0)
  if stage=="nonblock_policy":
   write(directory/"policy.json",{"synthetic_corruption":i});row["policy"]=identity(directory/"policy.json")
  else:
   row.update(expected_callback_kind="synthetic",expected_exit_kind="synthetic",expected_finish_kind="synthetic",
    expected_stop_kind="synthetic",expected_tls_kind="synthetic",image_identities_and_loaded_native_hashes_refreshed=True,
    copied_raw_object_and_original_text_hash_refreshed=stage=="nonblock_graph",
    low_level_control_has_no_runtime_admission_credit=True)
   images={}
   for key in ("linked","image"):
    file=directory/(key+".elf");file.write_bytes(elf(kind=2));images[key]=identity(file)
   row["images"]=images
   inventory=directory/"complete105-metadata-inventory.json"
   write(inventory,{"kind":"deliberately-invalid-saved-mutation-fixture","index":i})
   values=dict(executable={**images,"nonblock_metadata_inventory":identity(inventory)},physical={"synthetic":True},patches=[],symbols={},raw_object_updates={})
   if stage=="nonblock_graph":
    native=directory/"native-0.o";native.write_bytes(elf())
    values["raw_object_updates"]={raw_objects[0]["object"]["path"]:dict(path=str(native),
     object_sha256=identity(native)["sha256"],original_text_sha256=hashlib.sha256(b"\xc3").hexdigest())}
    values["patches"]=[dict(address=0x1000,before="90",after="c3")]
   filenames=dict(executable="executable.json",physical="physical-binding.json",patches="patches.json",
    symbols="symbol-changes.json",raw_object_updates="raw-object-updates.json")
   for key,filename in filenames.items():
    write(directory/filename,values[key]);row[key]=identity(directory/filename)
  write(directory/"result.json",row);controls_rows.append(row)
 artifacts={str(path.relative_to(boutput)):identity(path) for path in sorted(boutput.rglob("*")) if path.is_file()}
 write(boutput/"artifacts.json",artifacts)
 binding=dict(schema="heptakernel.disk-init-nonblock-runtime-binding-controls.v1",status="PASS",runtime_qualified=False,
  full_linux_acceptance="HOLD",guest_executions=0,changed_images_executed=0,rejection_controls=223,
  preserved_full_TLS_GET_rejection_controls=179,nonblock_binding_and_graph_controls=44,native_object_count=105,
  native_call_count=43,native_export_count=33,output=str(boutput),runtime_report=runtime_id,
  proof=identity(boutput/"proof.json"),artifact_manifest=identity(boutput/"artifacts.json"),
  source_inputs={source_name:identity(bp)},tools=dict(objdump=decoder,python=interpreter),controls=controls_rows,
  preserved_rejection_controls=80,preserved_pre_tls_rejection_controls=93,
  tls_argument_authority_dispatch_physical_and_native_controls=41,get_dispatch_work_guard_and_shared_graph_controls=45,
  stop_argument_alignment_restore_controls=13,finish_argument_guard_and_restore_controls=15,
  native_return_instruction_controls=7,observer_argument_and_guard_controls=9,reserved_stack_bytes=262144)
 for key in ("tls_graph","get_graph","stop_binding","initial_stack_bytes","bridge_transitive_bound_bytes",
  "publisher_transitive_bound_bytes","observer_transitive_bound_bytes","finish_transitive_bound_bytes",
  "maximum_stack_bytes","required_stack_bytes","expected_stop_kind","fatal_path_kind"):
  binding[key]=proof[key]
 for name in ("exit","callback","finish","tls"):
  for prefix in ("actual_","expected_"):binding[prefix+name+"_kind"]=proof[prefix+name+"_kind"]
 write(boutput/"report.json",binding)
 binding_stub=types.ModuleType("test_disk_init_nonblock_runtime_binding")
 binding_stub.SCHEMA=binding["schema"];binding_stub.source_paths=lambda:{bp}
 sys.modules[binding_stub.__name__]=binding_stub
 bound=ns["verify_binding"](binding,built)
 assert bound["controls"]==223 and bound["every_control_result_reread"] is True
 tout=root/"transport";tout.mkdir()
 for name in ("cc","ld"):(root/name).write_bytes(b"UNEXECUTED SYNTHETIC TOOL "+name.encode())
 fixture_source=b"UNEXECUTED SYNTHETIC ASSEMBLY FIXTURE\n"
 (tout/"transport.S").write_bytes(fixture_source)
 (tout/"transport.o").write_bytes(elf())
 (tout/"transport.so").write_bytes(elf(kind=3))
 symbols=dict(transport_raw0=0x2000,transport_raw1=0x2120,transport_raw2=0x2240,
  transport_context_backing=0x2360,transport_slot_backing=0x20400)
 base=0x10000000;pointers=[base+symbols["transport_raw"+str(i)]+64 for i in range(3)]
 context=base+symbols["transport_context_backing"]+64
 seed=bytes(range(32));traces=[];sentinels=list(producer_ns["SENTINELS"]);guard=producer_ns["GUARD"]
 for index,case in enumerate(cases):
  top=0x70000000;begin,bridge,end=[case[key] for key in ("begin","bridge","end")]
  choice=3 if begin else (1 if end==0 else 2 if end==16 else 3)
  returned=begin if begin else end;order=0x16 if begin else [0,0x1234,0x1235,0x1236][choice]
  args=[[pointers[0],160,context,122880,0x51,0x52,top-8,begin],[0]*8,[0]*8]
  if not begin:
   args[1]=[pointers[1] if case["relocate"] else pointers[0],160,0x600000,4096,context,122880,top-8,bridge]
   args[2]=[pointers[2] if case["relocate"] else pointers[0],160,context,122880,bridge&0xffffffff,0xdedecafebaadf00d,top-8,end]
  roots=[]
  for n,size in enumerate((160,160,160,122880)):
   raw=guard+hashlib.shake_256(seed+struct.pack("<QQ",index,n)).digest(size)+guard
   roots.append(dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
  traces.append(dict(case=case,returned=returned,choice=choice,order=order,
   call_counts=[1,0,0] if begin else [1,1,1],arguments=args,top=top,final=[returned,top]+sentinels,
   pointers=pointers,context_pointer=context,slot_pointer_after=pointers[(1 if begin else 2) if case["relocate"] else 0],
   complete_root_comparisons=roots,full_payload_and_both_guard_regions_equal=True))
 write(tout/"traces.json",dict(seed=seed.hex(),calls=traces))
 for index in (0,1):
  for stream in ("stdout","stderr"):(tout/("command-"+str(index)+"."+stream)).write_bytes(
   b"legitimate saved compiler warning\n" if index==0 and stream=="stderr" else b"")
 tools={name:identity(root/name) for name in ("cc","ld")};tools["python"]=interpreter
 commands=[
  dict(argv=[tools["cc"]["path"],"-m64","-c","-fPIC","-nostdlib",str(tout/"transport.S"),"-o",str(tout/"transport.o")],returncode=0),
  dict(argv=[tools["ld"]["path"],"-shared","-Bsymbolic","--no-undefined","-z","noexecstack","-o",str(tout/"transport.so"),str(tout/"transport.o")],returncode=0)]
 for index,command in enumerate(commands):
  command.update({key:identity(tout/("command-"+str(index)+"."+key)) for key in ("stdout","stderr")})
 transport=dict(schema="heptakernel.disk-init-nonblock-transport.v1",status="PASS",runtime_qualified=False,
  full_linux_acceptance="HOLD",real_hia_owner_executions=0,original_runtime_image_executions=0,
  privileged_calls=0,guest_executions=0,native_ordinary_semantics_qualified=False,pc_q35_execution_qualified=False,
  host_transport_calls=140,begin_refusal_cases=14,provider_return_cases=126,output=str(tout),runtime_report=runtime_id,
  source_inputs={"tests/test_disk_init_nonblock_transport.py":identity(tp)},tools=tools,
  original_runtime_binding=callback,production_transport_binding=callback,
  production_fragment_sha256=hashlib.sha256(b"synthetic production fragment").hexdigest(),
  root_payload_bytes_compared=140*(3*160+122880),root_guard_bytes_compared=140*5*128,commands=commands,
  historical_command_log_identity_bound=True)
 for key,file in (("fixture_source","transport.S"),("fixture_object","transport.o"),("fixture_library","transport.so"),("traces","traces.json")):
  transport[key]=identity(tout/file)
 flags=("explicit_callee_test_doubles","full_u64_begin_and_end_results","provider_result_zero_extended_from_u32",
 "caller_saved_registers_clobbered_by_doubles","root_reload_tested_after_captured_slot_changes",
 "terminal_and_fatal_selection_after_end","callee_saved_registers_preserved",
 "original_stack_pointer_restored","whole_loaded_fixture_text_reread")
 for key in flags:transport[key]=True
 write(tout/"report.json",transport)
 runtime_stub=types.ModuleType("build_disk_init_nonblock_runtime")
 runtime_stub.runtime_source_paths=lambda:{tp}
 def parse(raw):
  assert raw==elf(kind=3)
  return dict(symbols={name:dict(value=value) for name,value in symbols.items()})
 runtime_stub.elf=parse
 def callback_binder(linked,image,values):
  assert Path(linked)==Path(image)==tout/"transport.so" and values==symbols
  assert Path(linked).read_bytes()==elf(kind=3)
  return callback
 runtime_stub.nonblock_callback_binding=callback_binder
 producer_stub=types.ModuleType("test_disk_init_nonblock_transport")
 producer_stub.__file__=str(tp);producer_stub.fixture_source=lambda:fixture_source
 producer_stub.production_fragment=lambda:"synthetic production fragment";producer_stub.cases=producer_ns["cases"]
 sys.modules[runtime_stub.__name__]=runtime_stub;sys.modules[producer_stub.__name__]=producer_stub
 verified=ns["verify_transport"](transport,built)
 assert verified["historical_command_log_identity_bound"] is True
 assert verified["trace_recomputation"]["complete_root_hashes_recomputed"]==560
 def expect_reject(name,operation):
  try:operation()
  except (AssertionError,KeyError,FileNotFoundError):controls.append(dict(name=name,status="REJECT"))
  else:raise AssertionError("invalid saved artifact accepted: "+name)
 def changed_file(name,path,mutate,call,remove=False):
  path=Path(path);before=path.read_bytes()
  try:
   if remove:path.unlink()
   else:path.write_bytes(mutate(before))
   expect_reject(name,call)
  finally:path.write_bytes(before)
 changed_file("binding-missing-mutated-object",boutput/names[-1]/"native-0.o",None,
  lambda:ns["verify_binding"](binding,built),remove=True)
 changed_file("binding-control-result-content-changed",boutput/names[0]/"result.json",lambda b:b+b" ",
  lambda:ns["verify_binding"](binding,built))
 def omit_manifest():
  report=copy.deepcopy(binding);manifest=boutput/"artifacts.json";original=manifest.read_bytes();original_report=(boutput/"report.json").read_bytes()
  try:
   values=read_json(manifest);values.pop(names[0]+"/linked.elf");write(manifest,values)
   report["artifact_manifest"]=identity(manifest);write(boutput/"report.json",report)
   ns["verify_binding"](report,built)
  finally:manifest.write_bytes(original);(boutput/"report.json").write_bytes(original_report)
 expect_reject("binding-artifact-omitted-with-refreshed-manifest-identity",omit_manifest)
 def changed_proof():
  report=copy.deepcopy(binding);path=boutput/"proof.json";original=path.read_bytes();original_report=(boutput/"report.json").read_bytes()
  try:
   value=read_json(path);value["maximum_stack_bytes"]+=1;write(path,value);report["proof"]=identity(path)
   write(boutput/"report.json",report);ns["verify_binding"](report,built)
  finally:path.write_bytes(original);(boutput/"report.json").write_bytes(original_report)
 expect_reject("binding-proof-substitution-with-fresh-identity",changed_proof)
 changed_file("transport-missing-command-log",tout/"command-1.stdout",None,
  lambda:ns["verify_transport"](transport,built),remove=True)
 changed_file("transport-recorded-command-log-content-changed",tout/"command-0.stderr",lambda b:b+b"changed\n",
  lambda:ns["verify_transport"](transport,built))
 def changed_trace(name,mutate):
  path=tout/"traces.json";original=path.read_bytes();original_report=(tout/"report.json").read_bytes()
  report=copy.deepcopy(transport)
  try:
   data=read_json(path);mutate(data);write(path,data);report["traces"]=identity(path);write(tout/"report.json",report)
   expect_reject(name,lambda:ns["verify_transport"](report,built))
  finally:path.write_bytes(original);(tout/"report.json").write_bytes(original_report)
 changed_trace("transport-return-changed-with-fresh-trace-identity",lambda d:d["calls"][0].__setitem__("returned",0))
 changed_trace("transport-root-guard-hash-changed-with-fresh-identity",lambda d:d["calls"][0]["complete_root_comparisons"][0].__setitem__("sha256","0"*64))
 changed_trace("transport-case-order-swapped",lambda d:d["calls"].__setitem__(slice(0,2),d["calls"][:2][::-1]))
 changed_trace("transport-slot-reload-changed",lambda d:d["calls"][70].__setitem__("slot_pointer_after",pointers[0]))
 changed_trace("transport-u32-provider-status-not-zero-extended",lambda d:d["calls"][49]["arguments"][2].__setitem__(4,1<<32))
 def missing_bound_log():
  report=copy.deepcopy(transport);raw=(tout/"report.json").read_bytes()
  try:
   report["commands"][0].pop("stderr");write(tout/"report.json",report)
   ns["verify_transport"](report,built)
  finally:(tout/"report.json").write_bytes(raw)
 expect_reject("transport-bound-command-log-field-omitted",missing_bound_log)
 legacy=copy.deepcopy(transport);legacy.pop("historical_command_log_identity_bound")
 for command in legacy["commands"]:
  command.pop("stdout");command.pop("stderr")
 original=(tout/"report.json").read_bytes()
 try:
  write(tout/"report.json",legacy);legacy_result=ns["verify_transport"](legacy,built)
  assert legacy_result["historical_command_log_identity_bound"] is False
  assert legacy_result["commands"]["unbound_legacy_logs_are_first_observed_at_this_readback"] is True
 finally:(tout/"report.json").write_bytes(original)
 old_gap_reproduced=[False]
 def dangling_inventory():
  report=copy.deepcopy(binding)
  missing=boutput/names[0]/"complete105-metadata-inventory.json"
  manifest=boutput/"artifacts.json";report_path=boutput/"report.json"
  originals={path:path.read_bytes() for path in (missing,manifest,report_path)}
  try:
   missing.unlink();values=read_json(manifest)
   values.pop(names[0]+"/complete105-metadata-inventory.json")
   write(manifest,values);report["artifact_manifest"]=identity(manifest)
   write(report_path,report)
   old_result=old_ns["verify_binding"](report,built)
   assert old_result["status"]=="VERIFIED"
   old_gap_reproduced[0]=True
   ns["verify_binding"](report,built)
  finally:
   for path,raw in originals.items():path.write_bytes(raw)
 expect_reject("binding-dangling-inventory-after-file-and-manifest-removal",dangling_inventory)
 assert old_gap_reproduced[0]
 assert ns["verify_binding"](binding,built)==bound
 assert ns["verify_transport"](transport,built)==verified
 assert len(controls)==13
 print(json.dumps(dict(schema="heptakernel.nonblock105-saved-components-pure-file-check.v1",status="PASS",
  helper_git_blob=blob(p["helper"]),transport_git_blob=blob(p["new_transport"]),python=sys.version,
  AST_compiled_files=5,helper_exact_two_line_inventory_fix=True,original043_dangling_inventory_was_accepted=old_gap_reproduced[0],root_final_checker_AST_only_blob=p["final_checker_blob"],original_transport_AST_restored_exactly=True,original_transport_assertions=original_assertions,
  added_transport_assertions=2,only_two_log_identities_two_rereads_one_scope_flag_added=True,
  full_public_verify_binding_exercised=True,full_public_verify_transport_exercised=True,
  synthetic_controls_bound=223,synthetic_traces_recomputed=140,synthetic_root_hashes_recomputed=560,
  file_refusal_controls=controls,legacy_unbound_logs_never_promoted=True,nonempty_bound_compiler_stderr_accepted=True,
  real_file_IO=True,source_contract_and_ELF_callback_dependencies_are_explicit_test_stubs=True,
  unchanged_original_producer_case_enumerator_used=True,real_105_artifact_business_logic_validation=False,
  synthetic_receipts_are_not_native_execution_evidence=True,new_native_executions=0,new_guest_boots=0,
  shared_libraries_loaded=0,default105_qualified=False,full_linux_acceptance="HOLD"),sort_keys=True))
