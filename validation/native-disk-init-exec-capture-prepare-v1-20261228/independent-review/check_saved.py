#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent saved-byte review. No tested modules, libraries or oracles execute."""
from pathlib import Path
import argparse,ast,collections,gzip,hashlib,json,re,sys
assert __debug__ and not sys.flags.optimize
BASE=Path("/home/qq/heptakernel-b6dee9659703")
REPORT=BASE/"exec-capture-prepare-host-r1/report.json"
REPORT_SHA="24d85aa935011637d7499aec2a273ae8c3a485f67644656735d397b774173bb2"
FORMAL_SHA="684c63c39cd4b82345ba5a9c279d69ab539d73f7e003f07bf0ba3de3aead6264"
G=64;BINDING=131848;PACKET=390704;CAP=123040;SELECT=131808;GEN=131840
MAGIC=3544421156914547528;MASK=(1<<64)-1
WATCH={}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def bound(row):
 path=Path(row["path"]).resolve();raw=path.read_bytes()
 assert str(path)==row["path"] and len(raw)==row["bytes"] and sha(raw)==row["sha256"],str(path)
 WATCH[str(path)]=dict(row);return raw
def object_bytes(row):
 item=identity(row["path"]);assert item["sha256"]==row["object_sha256"]
 return bound(item)
def word(raw,offset):return int.from_bytes(raw[offset:offset+8],"little")
def signed(v):return v-(1<<64) if v>>63 else v
def hexword(v):return f"0x{v:016x}"
def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--output",type=Path,required=True)
 args=parser.parse_args();output=args.output.resolve();assert not output.exists()
 def deny(event,args):
  if event in ("subprocess.Popen","ctypes.dlopen","os.system","os.posix_spawn"):
   raise AssertionError("Review forbids payload execution: "+event)
  if event=="open":
   path,mode,flags=args
   writing=(isinstance(mode,str) and any(c in mode for c in "wax+")) or (isinstance(flags,int) and (flags&3)!=0)
   if writing:assert Path(path).resolve()==output,("unexpected write",path)
 sys.addaudithook(deny)
 result=dict(schema="heptakernel.exec-capture-prepare-independent-readonly-review.v1",
  status="REVIEWING",reviewer="uname_guest",reviewer_source=identity(Path(__file__)),
  new_capture_calls=0,new_adapter_calls=0,new_native_payload_calls=0,new_compiler_invocations=0,
  guest_executions=0,privileged_executions=0,tested_module_imports=0,
  frozen_source_or_report_writes=0,original_oracle_reexecuted=False,original_proof_gate_reexecuted=False)
 stage="report and actual terminal receipt"
 try:
  rid=identity(REPORT);assert rid["sha256"]==REPORT_SHA
  r=json.loads(bound(rid));assert r["status"]=="PASS";result["source_report"]=rid
  receipt_path=Path(__file__).resolve().parent/"original-run-receipt.json"
  receipt=json.loads(bound(identity(receipt_path)))
  pty=receipt["parsed"]
  assert pty["output_complete"] and not pty["text_is_lossy"] and not pty["truncated_before_offset"]
  assert pty["status"]["exit_code"]==0 and pty["status"]["state"]=="exited"
  terminal=json.loads(pty["text"])
  assert terminal["actual_capture_calls"]==25 and terminal["actual_adapter_calls"]==115 and terminal["status"]=="PASS"
  result["actual_run_terminal"]=dict(session_id=pty["session_id"],exit_code=0,
   output_complete=True,summary=terminal,receipt=identity(receipt_path))
  scope_names=("upstream_capture_invocation","composed_stack_scope","single_entry_kernel_owner_stack_proved",
   "physical_transport_executed","physical_page_writes","guest_executions","actual_image_publication",
   "default_runtime_adopted","runtime_qualified","full_linux_acceptance")
  result["declared_scope"]={k:r[k] for k in scope_names}
  assert not any(r[k] for k in ("single_entry_kernel_owner_stack_proved","physical_transport_executed",
   "physical_page_writes","guest_executions","actual_image_publication","default_runtime_adopted","runtime_qualified"))
  assert r["full_linux_acceptance"]=="HOLD"
  stage="actual harness and formal source flow"
  names=["src/disk_init_exec_capture_prepare_v1.hepta",
   "compatibility/disk-init-exec-capture-prepare-v1-abi.json",
   "tests/test_disk_init_exec_capture_prepare_v1.py",
   "tests/disk_init_exec_capture_prepare_v1_cases.py",
   "tools/author_disk_init_exec_capture_prepare_v1.py",
   "tests/test_disk_init_production_exec_capture_v1.py"]
  sources={name:bound(r["source_inputs"][name]) for name in names}
  formal=sources[names[0]];assert sha(formal)==FORMAL_SHA
  abi=json.loads(sources[names[1]]);assert abi["source_sha256"]==FORMAL_SHA
  assert abi["exact_root_bytes"]==[BINDING,PACKET] and abi["binding_regions"]["expected_capture_generation"]==[GEN,8]
  assert abi["immutable_capture_snapshot_caller_precondition"] and abi["window_byte_authentication_not_claimed"]
  harness=sources[names[2]].decode();model=sources[names[3]].decode();producer=sources[names[5]].decode()
  ast.parse(harness)
  make=next(n for n in ast.parse(model).body if isinstance(n,ast.FunctionDef) and n.name=="make_binding")
  ret=next(n for n in make.body if isinstance(n,ast.Return))
  assert ast.unparse(ret.value)=="raw + context + actual_work + selection + owners[272:280]"
  for fragment in ("before=[b.full() for b in self.roots]",
   "result=int(self.harness.fn(*args));after=[b.full() for b in self.roots]",
   "owners_before=before[1][G:-G]","owners_after=after[1][G:-G],work=after[2][G:-G]",
   "fixture['selection'],actual['owners_before'])",
   "result=int(self.fn(status,b.address,lengths[0],p.address,lengths[1]))",
   "if i==2 and reuse_work:case[k]=b.read();continue","else:assert packet is None",
   "if result==0:allowed=model.get(after[1],G)==model.PREPMAGIC"):
   assert fragment in harness,fragment
  assert "self.address=C.addressof(self.storage)+64" in producer
  assert "self.storage=C.create_string_buffer(raw,len(raw))" in producer
  assert "self.read();return self.storage.raw" in producer
  text=formal.decode()
  assert re.findall(r"^import (\w+)\(",text,re.M)==["native_disk_init_exec_commit_prepare_compact_v1"]
  header=re.search(r"^fn cp_capture_header\([\s\S]*?^end$",text,re.M)[0]
  for fragment in ('v46:u64 = const() {"value":123152}',
   'v47:u64 = call(b,v46) {"function":"cp_read"}',
   'v48:u64 = const() {"value":131840}',
   'v49:u64 = call(b,v48) {"function":"cp_read"}',
   "v50:bool = compare.eq(v47,v49)","bool.and(v135,v50)"):
   assert fragment in header,fragment
  admit=re.search(r"^fn cp_admit\([\s\S]*?^end$",text,re.M)[0]
  assert "branch v11 admitted(sb,sp) normalize(ss)" in admit
  read=re.search(r"^fn cp_read\([\s\S]*?^end$",text,re.M)[0]
  assert 'loop_v3:u64 = const() {"value":8}' in read and "int.shl.checked(byte_v8,byte_v10)" in read
  result["source_flow"]=dict(formal_source_sha256=FORMAL_SHA,source_inventory_members=len(r["source_inputs"]),
   source_files_reviewed=names,binding_bytes=BINDING,packet_bytes=PACKET,
   actual_generation_source="owners-before allocation body bytes 272:280",expected_generation_offset=GEN,
   work_generation_not_used_to_construct_expected_generation=True,full_u64_comparison_offsets=[CAP+112,GEN],
   nonzero_current_status_precedes_packet_clear=True,addresses_are_ctypes_storage_addresses_plus_guard=True,
   actual_function_results_and_actual_full_roots_are_saved=True)
  stage="all complete saved payloads"
  payloads={};compressed_bytes=0
  for key,row in r["payloads"].items():
   assert row["sha256"]==key
   assert Path(row["file"]["path"]).resolve().is_relative_to(REPORT.parent/"payloads")
   compressed=bound(row["file"]);raw=gzip.decompress(compressed)
   assert len(raw)==row["bytes"] and sha(raw)==key
   payloads[key]=raw;compressed_bytes+=len(compressed)
  assert len(payloads)==272
  references=collections.Counter()
  def saved(row):
   assert row==r["payloads"][row["sha256"]]
   references[row["sha256"]]+=1;return payloads[row["sha256"]]
  def guards(before,after,size):
   assert len(before)==len(after)==size+2*G
   assert before[:G]==after[:G] and before[-G:]==after[-G:]
  def interval(address,size):return [address-G,address+size+G]
  stage="capture records and actual owners roots"
  caps=r["capture_calls"];cb={};events=0;owner_values=set()
  assert len(caps)==r["actual_capture_calls"]==25
  for index,row in enumerate(caps):
   assert row["index"]==index and row["result"]==row["oracle_result"]
   assert row["ordinary_HIA_objects"]==3 and row["transport"]=="C-double" and not row["physical_transport_executed"]
   before=[saved(x) for x in row["before"]];after=[saved(x) for x in row["after"]]
   assert len(before)==len(after)==len(row["root_addresses"])==3
   for b,a,n in zip(before,after,(160,65600,8768),strict=True):guards(b,a,n)
   assert before[:2]==after[:2]
   assert set(row["pages_before"])==set(row["pages_after"])==set(row["page_addresses"])
   spans=[interval(a,n) for a,n in zip(row["root_addresses"],(160,65600,8768),strict=True)]
   for page,desc in row["pages_before"].items():
    old=saved(desc);new=saved(row["pages_after"][page]);guards(old,new,4096);assert old==new
    spans.append(interval(row["page_addresses"][page],4096))
   spans.sort();assert spans==row["full_allocation_intervals"]
   assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
   generation=word(before[1],G+272);owner_values.add(generation)
   trace=saved(row["trace"]);assert len(trace)%256==0
   for event in range(len(trace)//256):
    assert word(trace,event*256)==event+1 and word(trace,event*256+48)==generation
   events+=len(trace)//256
   cb[index]=dict(before=before,after=after,generation=generation)
  assert events==r["capture_transport_events"]==202
  stage="115 adapter records, associated snapshots and explicit mutations"
  primary=r["adapter_calls"];variants=r["variants"]
  assert len(primary)==r["primary_adapter_calls"]==109
  assert len(variants)==r["ordinary_provider_variant_calls"]==6 and all(len(v["calls"])==1 for v in variants)
  assert len(primary)+sum(len(v["calls"]) for v in variants)==r["actual_adapter_calls"]==115
  assert [x["index"] for x in primary]==list(range(109))
  assert len({tuple(x["actual_addresses"]) for x in primary})==1
  base=next(x for x in primary if x["descriptor"]["kind"]=="baseline")
  base_binding=payloads[base["before"][0]["sha256"]][G:-G]
  baseline_packet=payloads[base["after"][1]["sha256"]][G:-G]
  ab={};associations=[];mutations=[];kinds=collections.Counter()
  rows=[("primary",row) for row in primary]+[(v["name"],row) for v in variants for row in v["calls"]]
  for group,row in rows:
   desc=row["descriptor"];kind=desc["kind"];kinds[kind]+=1
   ci=desc["capture_index"];capture=cb[ci]
   before=[saved(x) for x in row["before"]];after=[saved(x) for x in row["after"]]
   assert len(before)==len(after)==len(row["actual_addresses"])==2
   for b,a,n in zip(before,after,(BINDING,PACKET),strict=True):guards(b,a,n)
   assert before[0]==after[0] and row["complete_readonly_binding_unchanged"] is True
   spans=sorted(interval(a,n) for a,n in zip(row["actual_addresses"],(BINDING,PACKET),strict=True))
   assert spans==row["full_allocation_intervals"] and spans[0][1]<=spans[1][0]
   binding=before[0][G:-G];ready=word(after[1],G)==MAGIC
   assert row["ready_present"] is ready and row["consumer_allowed"] is (row["result"]==0 and ready)
   assert row["result"]==row["oracle_result"]
   status=caps[ci]["result"]
   if kind in ("fixture","baseline","reuse"):
    assert row["current_capture_status"]==status
    assert binding[:160]==capture["after"][0][G:-G]
    assert binding[CAP:CAP+8768]==capture["after"][2][G:-G]
    assert binding[GEN:GEN+8]==capture["before"][1][G+272:G+280]
    associations.append(dict(adapter_index=row["index"],capture_index=ci,name=row["name"],kind=kind,
     capture_status=signed(status),adapter_status=signed(row["result"]),
     owner_generation=hexword(capture["generation"]),expected_generation=hexword(word(binding,GEN)),
     work_generation=hexword(word(binding,CAP+112)),complete_raw_and_capture_snapshots_equal=True,
     owners_before_sha256=caps[ci]["before"][1]["sha256"],binding_before_sha256=row["before"][0]["sha256"]))
   elif kind=="mutation":
    mutation=desc["mutation"];expected=bytearray(base_binding)
    for patch in mutation["patches"]:
     at=patch["offset"];value=bytes.fromhex(patch["data"]);assert 0<=at<=len(expected)-len(value)
     expected[at:at+len(value)]=value
    assert bytes(expected)==binding and ci==base["descriptor"]["capture_index"]
    assert row["name"]==mutation["name"] and row["lengths"]==mutation["lengths"]
    assert row["current_capture_status"]==(status if mutation["status_override"] is None else mutation["status_override"])
    assert before[1][G:-G]==baseline_packet
    mutations.append(desc["mutation_index"])
   elif kind=="provider-variant":
    expected=bytearray(base_binding)
    if desc["candidate_zero"]:expected[SELECT+8:SELECT+16]=bytes(8)
    assert bytes(expected)==binding and row["current_capture_status"]==status==0
    assert before[1][G:-G]==baseline_packet
   else:raise AssertionError(("unknown descriptor",kind))
   if group=="primary":ab[row["index"]]=(before,after)
  assert sorted(mutations)==list(range(84)) and len(mutations)==r["binding_mutation_cases"]
  assert len(associations)==25 and {x["capture_index"] for x in associations}==set(range(25))
  assert set(references)==set(payloads)
  stage="high32 single-edit controls"
  high=[]
  for name,at in (("capture-generation-high32",CAP+112),("expected-generation-high32",GEN)):
   row=next(x for x in primary if x["name"]==name);before,after=ab[row["index"]]
   binding=before[0][G:-G]
   changed=[i for i,(a,b) in enumerate(zip(base_binding,binding,strict=True)) if a!=b]
   assert changed==[at+4] and word(binding,at)^word(base_binding,at)==1<<32
   other=GEN if at==CAP+112 else CAP+112
   assert word(binding,other)==word(base_binding,other)
   assert row["result"]==((-5)&MASK) and not row["consumer_allowed"] and not row["ready_present"]
   assert before[1][G+8:]==after[1][G+8:] and after[1][G:G+8]==bytes(8)
   high.append(dict(index=row["index"],name=name,capture_index=row["descriptor"]["capture_index"],
    changed_binding_byte_offsets=changed,word_offset=at,before=hexword(word(base_binding,at)),
    after=hexword(word(binding,at)),unchanged_other_generation=hexword(word(binding,other)),
    xor=hexword(1<<32),return_code=-5,packet_only_ready_word_cleared=True,full_guards_preserved=True))
  stage="same-allocation success current-error recovery"
  reuse=[x for x in primary if x["descriptor"]["kind"]=="reuse"]
  assert [x["descriptor"]["reuse_index"] for x in reuse]==[0,1,2]
  ci=[x["descriptor"]["capture_index"] for x in reuse];cr=[caps[i] for i in ci]
  assert ci==[22,23,24] and [x["index"] for x in reuse]==[106,107,108]
  assert len({tuple(x["root_addresses"]) for x in cr})==len({tuple(x["actual_addresses"]) for x in reuse})==1
  assert [x["reuse_work"] for x in cr]==[False,True,True] and [x["reuse_packet"] for x in reuse]==[False,True,True]
  assert [signed(x["result"]) for x in cr]==[0,-22,0] and [signed(x["result"]) for x in reuse]==[0,-22,0]
  for a,b in zip(ci,ci[1:]):assert cb[a]["after"][2]==cb[b]["before"][2]
  for a,b in zip(reuse,reuse[1:]):assert ab[a["index"]][1][1]==ab[b["index"]][0][1]
  assert cb[23]["before"][2]==cb[23]["after"][2] and ab[107][0]==ab[107][1]
  assert reuse[1]["ready_present"] and not reuse[1]["consumer_allowed"]
  assert reuse[0]["consumer_allowed"] and reuse[2]["consumer_allowed"]
  assert ab[108][1][1]!=ab[106][1][1]
  reused=dict(capture_indices=ci,adapter_indices=[106,107,108],
   capture_root_addresses=cr[0]["root_addresses"],adapter_root_addresses=reuse[0]["actual_addresses"],
   capture_full_allocation_intervals=[x["full_allocation_intervals"] for x in cr],
   adapter_full_allocation_intervals=reuse[0]["full_allocation_intervals"],
   capture_statuses=[0,-22,0],adapter_statuses=[0,-22,0],
   ready_present=[x["ready_present"] for x in reuse],host_consumer_predicate=[x["consumer_allowed"] for x in reuse],
   complete_work_allocation_continuity=True,complete_packet_allocation_continuity=True,
   refusal_preserves_complete_work_and_packet=True,recovery_packet_differs_from_prior_success=True,
   raw_syscall_numbers=[hexword(word(cb[i]["before"][0],G+112)) for i in ci],
   work_allocation_bytes=8896,packet_allocation_bytes=390832,actual_publisher_executed=False)
  stage="bound graph scope metadata and actual file identities"
  n=json.loads(bound(r["native_report"]));previous=json.loads(bound(r["capture_host_report"]))
  qualified=json.loads(bound(r["compact_qualification"]))
  assert n["status"]=="COMPILED" and len(n["objects"])==13
  assert set(n["object_order"])==set(n["objects"])
  for row in n["objects"].values():object_bytes(row)
  gate=n["graph"]["prelink"]
  assert (gate["code"],gate["objects"],gate["records"],gate["relocations"])==(0,13,32,18)
  assert gate["admitted_object_sha256"]==[n["objects"][k]["object_sha256"] for k in n["object_order"]]
  assert n["objects"]["caller"]["source_sha256"]==FORMAL_SHA
  bound(n["shared_library"])
  graph=r["capture_host_graph"];assert graph==previous["host_graph"]
  assert len(graph["object_paths"])==len(graph["object_sha256"])==4 and graph["transport"]=="C-double"
  for path,digest in zip(graph["object_paths"],graph["object_sha256"],strict=True):
   item=identity(path);assert item["sha256"]==digest;bound(item)
  for key in ("source","object","library"):bound(graph[key])
  assert graph["sealed_inputs"]["object_sha256"]==graph["object_sha256"]
  assert graph["sealed_inputs"]["immutable_memfd_inputs"] and not graph["real_physical_transport"]
  for variant in variants:
   assert len(variant["objects"])==13 and variant["graph"]["prelink"]["objects"]==13
   assert variant["graph"]["prelink"]["code"]==0
   assert variant["objects"]["caller"]["object_sha256"]==n["objects"]["caller"]["object_sha256"]
   bound(variant["library"])
  assert qualified["actual_compact_calls"]==qualified["saved_guarded_records"]==89
  assert qualified["full_composition_report"]==r["native_report"]
  assert r["original_compact_calls_reexecuted"]==0
  graphs=dict(adapter_objects=13,adapter_records=32,adapter_relocations=18,
   adapter_object_roles=n["object_order"],adapter_object_sha256=gate["admitted_object_sha256"],
   adapter_library=n["shared_library"],capture_objects=4,capture_HIA_objects=3,capture_C_double_objects=1,
   capture_library=graph["library"],capture_object_sha256=graph["object_sha256"],
   capture_is_separate_host_call=True,variants=6,variant_objects_each=13,
   original_compact_qualification_calls=89,original_compact_calls_reexecuted=0,
   full_composition_required_stack_bytes=r["full_composition_required_stack_bytes"],
   remaining_peak_bytes=r["remaining_peak_bytes"],single_entry_kernel_owner_stack_proved=False)
  stage="protected files unchanged at review end"
  for item in list(WATCH.values()):assert identity(item["path"])==item,item["path"]
  result.update(status="PASS",counts=dict(capture_records=25,primary_adapter_records=109,
   provider_variant_adapter_records=6,total_adapter_records=115,binding_mutations=84,capture_transport_events=202,
   unique_payloads=len(payloads),unique_uncompressed_payload_bytes=sum(map(len,payloads.values())),
   compressed_payload_bytes=compressed_bytes,payload_references=sum(references.values()),
   referenced_payload_bytes=sum(len(payloads[k])*n for k,n in references.items())),
   descriptor_kind_counts=dict(kinds),observed_owner_generations=[hexword(v) for v in sorted(owner_values)],
   same_call_associations=associations,high32_single_mutations=high,same_allocation_reuse=reused,graph_scope=graphs,
   frozen_file_identities_reread=len(WATCH),file_identities=sorted(WATCH.values(),key=lambda x:x["path"]),
   scope_notes=[
    "Consumer refusal is the observed host predicate current result == 0 and actual READY; no production consumer or image publication executed.",
    "Expected generation is caller-supplied in an immutable binding snapshot. This harness copies actual same-call owners-before bytes 272:280.",
    "Observed actual owner generation values are listed; the two isolated high32 mutation cases are negative controls.",
    "The 13-object graph starts at adapter and reaches compact preparation. Capture is a separate 3-HIA-plus-C-double invocation.",
    "This review executed no tested code, original oracle, original proof gate, compiler, native payload, guest or privileged payload."])
 except BaseException as error:
  result.update(status="ERROR",stage=stage,error=repr(error));raise
 finally:
  with output.open("x") as stream:json.dump(result,stream,sort_keys=True,indent=2);stream.write("\n")
 print(json.dumps(dict(status=result["status"],report=identity(output),counts=result.get("counts"),
  observed_owner_generations=result.get("observed_owner_generations"),high32=result.get("high32_single_mutations"),
  reuse=result.get("same_allocation_reuse"),frozen_files=result.get("frozen_file_identities_reread")),sort_keys=True))
if __name__=="__main__":main()
