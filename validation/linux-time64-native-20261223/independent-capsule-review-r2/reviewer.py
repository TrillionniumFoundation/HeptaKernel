import collections,hashlib,json,os,stat,struct,sys,tarfile,traceback
from pathlib import Path
D=json.loads(sys.stdin.buffer.read());N=Path(D["root"]);OUT=N/"evidence-review-r2"
assert not OUT.exists();OUT.mkdir()
forbidden=[]
def audit(event,args):
 if event=="subprocess.Popen" or event in ("os.system","os.exec","pty.spawn") or event.startswith(("ctypes.","socket.")):
  forbidden.append(dict(event=event,args=[repr(x) for x in args]));raise AssertionError(("forbidden operation",event))
 if event=="open" and isinstance(args[0],(str,bytes,os.PathLike)):
  p=Path(os.fsdecode(args[0])).absolute();mode=args[1] or "";flags=args[2]
  assert not p.is_relative_to(N.parent) or p.is_relative_to(N),str(p)
  if any(c in mode for c in "wax+") or flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND):assert p.is_relative_to(OUT),str(p)
sys.addaudithook(audit)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(p):
 raw=p.read_bytes();return dict(path=str(p),bytes=len(raw),sha256=sha(raw),mode=stat.S_IMODE(p.stat().st_mode))
def put(name,value):(OUT/name).write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
(OUT/"review-driver.py").write_text(D["driver"]);put("review-input.json",D)
result=dict(schema="heptakernel.external-time64-native-evidence-review.v1",status="RUNNING",
 project_code_imports=0,project_code_executions=0,new_compilers=0,new_decoders=0,new_gates=0,
 new_subject_loads=0,new_subject_calls=0,new_guests=0,new_privileged_operations=0)
try:
 original=N/"original-raw-evidence.tar.xz";before=identity(original);assert before["sha256"]==D["archive_sha256"]
 inventory=json.loads((N/"archive-member-inventory.json").read_bytes());blobs={};modes={}
 with tarfile.open(original,"r:xz") as tf:
  for m in tf:
   row=inventory["members"][m.name];assert m.mode==row["mode"] and m.size==row["bytes"]
   if m.isfile():
    raw=tf.extractfile(m).read();assert sha(raw)==row["sha256"]
    blobs[m.name]=raw;modes[m.name]=m.mode
 assert len(blobs)==159 and sum(map(len,blobs.values()))==18394261
 names=["time64-values-"+x+"-r1/report.json" for x in ("build","host","replay")]
 build,host,replay=[json.loads(blobs[n]) for n in names]
 assert (build["status"],host["status"],replay["status"])==("COMPILED","PASS","SAVED_READBACK")
 prefix_source="/workspace/scratch/1bc290c9ba72/HeptaKernel/"
 prefix_work="/workspace/scratch/1bc290c9ba72/heptakernel-work/"
 mappings=[];unmapped=[]
 def member_path(path):
  if path.startswith(prefix_source):return "time64-values-build-r1/inputs/"+path[len(prefix_source):]
  if path.startswith(prefix_work):return path[len(prefix_work):]
  return None
 def bind(row,where):
  member=member_path(row["path"])
  if member not in blobs:
   unmapped.append(dict(where=where,original_path=row["path"],mapped_member=member,identity=row))
   assert row["path"].startswith("/usr/"),(where,row["path"],member)
   return
  raw=blobs[member];assert row["bytes"]==len(raw) and row["sha256"]==sha(raw),(where,member)
  if "mode" in row:assert row["mode"]==modes[member],(where,member)
  mappings.append(dict(where=where,original_path=row["path"],archive_member=member,bytes=len(raw),mode=modes[member],sha256=sha(raw)))
 def walk(value,where):
  if isinstance(value,dict):
   if all(k in value for k in ("path","bytes","sha256")):bind(value,where)
   else:
    for k,v in value.items():walk(v,where+"."+k)
  elif isinstance(value,list):
   for i,v in enumerate(value):walk(v,where+"["+str(i)+"]")
 for label,report in zip(("build","host","replay"),(build,host,replay),strict=True):walk(report,label)
 assert len(build["source_inputs"])==78
 source_members={"time64-values-build-r1/inputs/"+rel for rel in build["source_inputs"]}
 assert source_members=={n for n in blobs if n.startswith("time64-values-build-r1/inputs/")}
 artifacts={n[len("time64-values-build-r1/"):] for n in blobs if n.startswith("time64-values-build-r1/") and n!=names[0] and not n.startswith("time64-values-build-r1/inputs/")}
 assert set(build["artifact_files"])==artifacts
 assert set(host["artifact_files"])=={"journal.jsonl","observations.jsonl"}
 assert build["compiler_qualification"]["report_sha256"]==sha(blobs["restored-tools/qualified-tools/disjoint/report.json"])
 assert build["compiler_qualification"]["compiler_sha256"]==build["compilers"]["disjoint"]["sha256"]
 object_raw=blobs["time64-values-build-r1/objects/subject.o"];source_raw=blobs["time64-values-build-r1/inputs/src/linux_time64_values_v1.hepta"]
 compile_records=[]
 for i in range(2):
  stem="time64-values-build-r1/objects/compile-"+str(i);meta=json.loads(blobs[stem+".json"])
  assert meta["returncode"]==0 and meta["empty_PATH"] is True and meta["argv"]==[build["compilers"]["disjoint"]["path"]]
  assert blobs[stem+".stdin"]==source_raw and blobs[stem+".stdout"]==object_raw and blobs[stem+".stderr"]==b""
  compile_records.append(dict(command_member=stem+".json",metadata=meta,stdin_member=stem+".stdin",stdout_member=stem+".stdout",stderr_member=stem+".stderr"))
 assert build["completed_subject_compiles"]==2
 def elf(raw):
  assert raw[:6]==b"\x7fELF\x02\x01"
  kind,machine,version,entry,phoff,shoff,flags,ehsize,phentsize,phnum,shentsize,shnum,shstrndx=struct.unpack_from("<HHIQQQIHHHHHH",raw,16)
  assert machine==62 and version==1 and ehsize==64 and shentsize==64 and 0<shnum and shstrndx<shnum and shoff+shnum*64<=len(raw)
  rows=[struct.unpack_from("<IIQQQQIIQQ",raw,shoff+64*i) for i in range(shnum)]
  r=rows[shstrndx];strings=raw[r[4]:r[4]+r[5]];sections={}
  for index,r in enumerate(rows):
   start,typ,flags,addr,offset,size,link,info,align,entsize=r
   assert start<len(strings);end=strings.find(b"\0",start);assert end>=start
   name=strings[start:end].decode("ascii")
   if typ!=8:assert offset+size<=len(raw)
   sections[name]=dict(index=index,type=typ,address=addr,size=size,link=link,entsize=entsize,data=raw[offset:offset+size] if typ!=8 else b"")
  symbols={}
  for section in sections.values():
   if section["type"]!=2:continue
   assert section["entsize"]==24 and section["size"]%24==0
   r=rows[section["link"]];strings=raw[r[4]:r[4]+r[5]]
   for off in range(0,section["size"],24):
    start,info,other,index,value,size=struct.unpack_from("<IBBHQQ",section["data"],off)
    end=strings.find(b"\0",start);assert end>=start
    name=strings[start:end].decode("ascii")
    if name:symbols[name]=dict(info=info,section=index,value=value,size=size)
  return kind,sections,symbols
 ok,osec,osym=elf(object_raw);lk,lsec,lsym=elf(blobs[member_path(build["library"]["path"])])
 assert ok==1 and lk==3 and osec[".text"]["data"]==lsec[".text"]["data"]
 assert osec[".hia.abi"]["data"]==lsec[".hia.abi"]["data"] and len(osec[".hia.abi"]["data"])==1632
 assert not any(s["size"] for table in (osec,lsec) for s in table.values() if s["type"] in (4,9))
 text=lsec[".text"]["data"];assert len(text)==13338 and sha(text)==build["text_binding"]["text_sha256"]==host["loaded"]["text_sha256"]
 exports={name:row for name,row in lsym.items() if row["info"]==18 and row["section"]==lsec[".text"]["index"]}
 assert set(exports)==set(host["calls_by_export"])==set(build["stack"]["exports"]) and len(exports)==5
 assert not [name for name,row in lsym.items() if row["section"]==0]
 for name,row in exports.items():
  assert row["value"]==build["text_binding"]["export_offsets"][name]
  assert host["loaded"]["load_base"]+row["value"]==host["loaded"]["function_addresses"][name]
 assert host["loaded"]["load_base"]+lsec[".text"]["address"]==host["loaded"]["text_address"]
 assert len(text)==host["loaded"]["text_bytes"]
 gate=build["graph"]["prelink"];gate_o=blobs["time64-values-build-r1/admission/gate.o"];gate_so=blobs["time64-values-build-r1/admission/gate.so"]
 assert gate_o==blobs["time64-values-build-r1/admission/gate.stdout"] and blobs["time64-values-build-r1/admission/gate.stderr"]==b""
 assert sha(gate_o)==gate["native_gate"]["object_sha256"]
 gate_text=elf(gate_o)[1][".text"]["data"]
 assert gate_text==elf(gate_so)[1][".text"]["data"] and sha(gate_text)==gate["native_gate"]["loaded_complete_text_sha256"]
 for key,name in (("input_sha256","bundle.bin"),("output_sha256","gate-output.bin"),("workspace_sha256","gate-workspace.bin")):assert gate[key]==sha(blobs["time64-values-build-r1/admission/"+name])
 answer=blobs["time64-values-build-r1/admission/gate-output.bin"]
 assert len(answer)==256 and answer[:8]==b"HIALVO01" and struct.unpack_from("<4Q",answer,8)==(1,5,0,0) and answer[40:]==bytes(216)
 assert len(blobs["time64-values-build-r1/admission/gate-workspace.bin"])==65536 and gate["admitted_object_sha256"]==[sha(object_raw)]
 assert (gate["objects"],gate["records"],gate["relocations"],gate["code"])==(1,5,0,0)
 assert blobs["time64-values-build-r1/decoder/text.bin"]==text
 decoder_meta=json.loads(blobs["time64-values-build-r1/decoder/objdump.json"])
 assert decoder_meta["returncode"]==0 and member_path(decoder_meta["argv"][-1])=="time64-values-build-r1/decoder/text.bin"
 assert decoder_meta["argv"][0]==build["decoder"]["path"] and blobs["time64-values-build-r1/decoder/objdump.stderr"]==b"" and blobs["time64-values-build-r1/decoder/objdump.stdout"]
 for row in build["stack"]["exports"].values():assert row["required_stack_bytes"]==3*(row["body_bytes"]+8)+4096<=65536
 assert build["stack"]["maximum_required_stack_bytes"]==max(v["required_stack_bytes"] for v in build["stack"]["exports"].values())==14176
 obs=[json.loads(line) for line in blobs["time64-values-host-r1/observations.jsonl"].splitlines()]
 journal=[json.loads(line) for line in blobs["time64-values-host-r1/journal.jsonl"].splitlines()]
 assert len(obs)==4436==host["completed_calls"]==replay["rechecked_calls"] and len(journal)==8872
 mutable={"native_linux_ns_to_timespec64_v1":{1},"native_linux_timespec64_to_ns_v1":{1},"native_linux_timespec64_validate_v1":set(),"native_linux_timespec64_compare_v1":{2},"native_linux_timespec64_add_safe_v1":{2}}
 words={"native_linux_ns_to_timespec64_v1":{0},"native_linux_timespec64_validate_v1":{1},"native_linux_timespec64_to_ns_v1":set(),"native_linux_timespec64_compare_v1":set(),"native_linux_timespec64_add_safe_v1":set()}
 argc={"native_linux_ns_to_timespec64_v1":2,"native_linux_timespec64_validate_v1":2,"native_linux_timespec64_to_ns_v1":2,"native_linux_timespec64_compare_v1":3,"native_linux_timespec64_add_safe_v1":3}
 counts=collections.Counter();align_counts=collections.Counter();byte_counts=collections.Counter();paired={}
 root_count=readonly_roots=refusals=total_bytes=scalars=0
 for at,row in enumerate(obs):
  assert set(row)=={"alignment","arguments","entry","id","result","roots"}
  alignment=row["alignment"];entry=row["entry"];case=row["id"];ret=row["result"];args=row["arguments"]
  assert alignment in (0,1) and entry in exports and isinstance(case,str) and type(ret) is int and 0<=ret<(1<<64) and len(args)==argc[entry]
  for event,got in zip(("started","returned"),journal[at*2:at*2+2],strict=True):assert got==dict(event=event,id=case,entry=entry,alignment=alignment)
  indices=[];scalar_indices=set()
  for i,arg in enumerate(args):
   assert len(arg)==1
   if "word" in arg:assert type(arg["word"]) is int and 0<=arg["word"]<(1<<64);scalar_indices.add(i);scalars+=1
   else:assert set(arg)=={"hex"} and bytes.fromhex(arg["hex"]).hex()==arg["hex"];indices.append(i)
  assert scalar_indices==words[entry] and [r["index"] for r in row["roots"]]==indices
  ranges=[];logical=[]
  for root in row["roots"]:
   assert set(root)=={"address","allocation_address","before_hex","after_hex","index"}
   index=root["index"];payload=bytes.fromhex(args[index]["hex"])
   before_root=bytes.fromhex(root["before_hex"]);after_root=bytes.fromhex(root["after_hex"]);start=root["address"]-root["allocation_address"]
   assert start==32+alignment and root["address"]%8==alignment and len(before_root)==len(after_root)==start+len(payload)+32
   assert before_root[start:start+len(payload)]==payload and before_root[:start]==after_root[:start] and before_root[start+len(payload):]==after_root[start+len(payload):]
   if index not in mutable[entry]:assert before_root==after_root;readonly_roots+=1
   if ret==(1<<64)-22:assert before_root==after_root
   assert type(root["allocation_address"]) is int and 0<root["allocation_address"]<root["address"]<(1<<64)
   end=root["allocation_address"]+len(before_root);assert end<(1<<64)
   ranges.append((root["allocation_address"],end));logical.append((index,after_root[start:start+len(payload)].hex()))
   total_bytes+=len(after_root);byte_counts[alignment]+=len(after_root);root_count+=1
  ranges.sort();assert all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:]))
  key=(entry,case);paired.setdefault(key,{});assert alignment not in paired[key]
  paired[key][alignment]=dict(arguments=args,result=ret,logical_outputs=logical)
  counts[entry]+=1;align_counts[alignment]+=1
  if ret==(1<<64)-22:refusals+=1
 assert len(paired)==2218==host["case_count"] and align_counts=={0:2218,1:2218} and host["alignments"]==[0,1]
 assert all(set(p)=={0,1} and p[0]==p[1] for p in paired.values())
 assert dict(counts)==host["calls_by_export"] and total_bytes==788978==host["complete_root_and_guard_bytes_compared"]
 assert json.loads(blobs["commands/time64-values-build-r1.stdout"])["status"]=="COMPILED"
 assert json.loads(blobs["commands/time64-values-host-r1.stdout"])["completed_calls"]==4436
 assert blobs["commands/time64-values-build-r1.stderr"]==blobs["commands/time64-values-host-r1.stderr"]==b""
 assert replay["new_compilers"]==replay["new_decoders"]==replay["new_library_loads"]==replay["new_subject_calls"]==0
 assert host["guest_executions"]==build["guest_executions"]==0 and not host["default_runtime_integrated"] and not host["syscall_complete"]
 assert identity(original)==before and not forbidden
 missing=[name for name in ("tests/test_linux_time64_native.py","tests/test_linux_time64_values_v1_models.py") if name not in build["source_inputs"]]
 limits=[
 "No authoritative original outer process request/start/exit/timeout/cancellation record is present for build, host, or replay.",
 "Build and host have stdout/stderr files; replay has only its JSON report and no command or terminal streams.",
 "Two subject compiler JSON records and one decoder JSON record retain argv/elapsed/empty_PATH/returncode, but are producer-local, not independent runtime job receipts.",
 "Gate compilation has source/object/stdout/stderr and gate receipt, but no dedicated argv/start/returncode. Link/nm commands and streams are not separately retained.",
 "Loaded-text hashes and addresses are reported; no separate original process-level load audit or complete captured loaded-text byte file is present.",
 "All 78 declared source snapshots bind exactly. No actual-open/import audit proves they equal the dynamically read closure.",
 "Saved readback's count is a consistent original report assertion; this review did not rerun its verifier.",
 "Only original data were parsed. Arithmetic oracle/corpus generation, instruction decoding and project functions were not executed; arbitrary report authorship is not proved."]
 result.update(status="PASS_WITH_EVIDENCE_LIMITS",archive=before,original_archive_git=D["archive_git"],original_commit=D["commit"],
 regular_members=159,directory_members=33,payload_bytes=18394261,
 prior_review_failure_preserved=dict(path=str(N/"evidence-review-r1/report.json"),cause="reviewer assumed max(1,payload length), but archived GuardedRoot uses exact payload length",producer_failure=False),
 guard_span_contract="32+alignment + exact payload length +32",
 explicit_path_mapping=dict(source_prefix=prefix_source,source_member_prefix="time64-values-build-r1/inputs/",work_prefix=prefix_work,work_member_prefix=""),
 identity_reference_bindings=mappings,unavailable_identity_references=unmapped,source_snapshots=78,dynamic_source_read_audit_present=False,
 build_artifacts=len(artifacts),journal_rows=8872,paired_started_returned_records=4436,observation_records=4436,unique_cases=2218,
 alignments=dict(align_counts),calls_by_export=dict(counts),full_recorded_comparison_bytes=total_bytes,compared_bytes_by_alignment=dict(byte_counts),
 recorded_roots=root_count,unchanged_readonly_roots=readonly_roots,preserved_refusal_returns=refusals,scalar_argument_records=scalars,
 whole_guards_preserved=True,all_allocations_pairwise_disjoint=True,full_arguments_results_and_logical_outputs_equal_between_alignments=True,
 object_identity=dict(bytes=len(object_raw),sha256=sha(object_raw)),linked_identity=build["library"],
 complete_object_and_linked_text_identical=True,complete_metadata_sections_identical=True,original_compiler_records=compile_records,
 original_decoder_command=decoder_meta,reported_stack_formula_checked_without_redecoding=True,reported_maximum_stack_required=14176,
 loaded_address_arithmetic_matches_linked_symbols=True,loaded_live_memory_reobserved=False,
 diagnostic_first_compile_object_identical=blobs["time64-first-compile/subject.o"]==object_raw,
 controls_logs_present=True,control_test_sources_not_in_capsule=missing,process_evidence_limits=limits,
 original_reports={name:dict(archive_member=name,bytes=len(blobs[name]),sha256=sha(blobs[name]),mode=modes[name],
 preserved_copy=str(N/"original-report-copies"/name)) for name in names})
 put("report.json",result)
except BaseException as error:
 result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc(),forbidden_events=forbidden);put("report.json",result);raise
print(json.dumps(dict(status=result["status"],report=identity(OUT/"report.json"),sources=78,returns=4436,
 alignments=dict(align_counts),compared_bytes=total_bytes,roots=root_count,identity_bindings=len(mappings),
 unavailable_refs=unmapped,process_evidence_limits=limits,project_imports=0,compilers=0,decoders=0,gates=0,subjects=0,guests=0),sort_keys=True))
