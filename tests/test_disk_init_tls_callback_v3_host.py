#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute TLS-aware callbacks on ordinary bytes with explicit hardware doubles."""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,hashlib,json,re,secrets,shutil,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("TLS callback host checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import disk_init_tls_callback_v3_build_support as native
import disk_init_tls_callback_v3_oracle as model
import test_disk_init_tls_set_host as original
import test_default_task_tls_authority_v2_host as ordinary
import test_disk_init_tls_owner as roots
sha,identity,elf=native.sha,native.identity,native.elf
prelink=native.frame.original.prelink
SCHEMA="heptakernel.disk-init-tls-callback-v3-host.v1"
OPERATIONS=("initialize_prepare","initialize_finish","enter","route_finish","return_prepare","return_finish","initialize","route","finish")
SIZES=(160,112,512,4096)
BACKING=(192,144,544,4128)

def predict(operation,roots,lengths,scalar=0):
 aux=2 if operation in ("return_prepare","return_finish","finish") else 1
 status,changed=model.prediction(operation,(roots[0],roots[aux],roots[3]),
  (lengths[0],lengths[aux],lengths[3]),scalar)
 result=list(roots);result[0],result[aux],result[3]=changed
 return status,tuple(result)

def changed(roots,index,at,value):
 result=list(roots);raw=bytearray(result[index]);model.put(raw,at,value);result[index]=bytes(raw);return tuple(result)

def initial(seed,label,number=158,option=0x1002,desired=4096):
 def random(tag,size):return hashlib.shake_256(seed+label.encode()+tag.encode()).digest(size)
 return (model.frame(number,option,desired)+random("frame",32),
  model.config()+random("config",32),random("runtime",544),bytes(4096)+random("state",32))

def entry_capture(roots,frame=None):
 result=list(roots)
 if frame is not None:result[0]=frame+result[0][160:]
 state=bytearray(result[3]);state[model.WIT:model.WIT+288]=model.witness(result[1][:112],result[0][:160],state)
 result[3]=bytes(state);return tuple(result)

def return_capture(roots,bridge=0,result=None):
 rows=list(roots);state=bytearray(rows[3]);runtime=bytearray(rows[2]);frame=bytearray(rows[0])
 if result is not None:model.put(frame,112,result)
 for at,value in ((16,12),(32,(model.word(runtime,32)+1)&model.MASK),
  (184,model.word(state,model.WIT+64)),(192,model.word(state,56))):model.put(runtime,at,value)
 model.put(state,48,bridge);state[model.POST:model.POST+288]=model.witness(bytes(state[128:240]),bytes(frame[:160]),state)
 rows[0],rows[2],rows[3]=bytes(frame),bytes(runtime),bytes(state);return tuple(rows)

def transport_check(previous,current,transport):
 assert all(len(a)==len(b) for a,b in zip(previous,current,strict=True))
 if transport=="none":assert previous==current;return
 assert previous[1]==current[1]
 allowed=(range(320,608),) if transport=="entry" else (range(48,56),range(3200,3488))
 allowed_set=set().union(*allowed)
 assert all(a==b or i in allowed_set for i,(a,b) in enumerate(zip(previous[3],current[3],strict=True)))
 if transport=="entry":assert previous[2]==current[2]
 else:
  assert previous[0][:112]==current[0][:112] and previous[0][120:]==current[0][120:]
  changed_runtime=set().union(*(range(at,at+8) for at in (16,32,184,192)))
  assert all(a==b or i in changed_runtime for i,(a,b) in enumerate(zip(previous[2],current[2],strict=True)))

def cases(seed):
 rows=[];outputs={}
 def add(name,operation,before,lengths=SIZES,scalar=0,previous=None,transport="none"):
  before=tuple(map(bytes,before));lengths=tuple(lengths)
  if previous is not None:transport_check(outputs[previous],before,transport)
  assert name not in outputs
  row=dict(name=name,operation=operation,before=before,lengths=lengths,scalar=scalar,previous=previous,transport=transport)
  status,after=predict(operation,before,lengths,scalar);rows.append(row);outputs[name]=after;return status,after
 for option in (0x1001,0x1002,0x1234567800001001,0xffffffff00001002,0x1003,0x1004,0x1005):
  for desired in (0,1,42,43,44,4096,1<<32,model.LIMIT-1,model.LIMIT,model.MASK):
   name=f"series-{option:x}-{desired:x}";start=initial(seed,name,option=option,desired=desired)
   status,ready=add(name+"-initialize","initialize",start);assert status==0
   status,routed=add(name+"-route","route",entry_capture(ready),previous=name+"-initialize",transport="entry")
   if status in (0,1):
    prepared=return_capture(routed,result=None if status==0 else model.code(-38))
    finish,done=add(name+"-finish","finish",prepared,previous=name+"-route",transport="return");assert finish==0
    after_entry=entry_capture(done,model.frame(number=39,desired=0))
    delegated,waiting=add(name+"-next-nontls","route",after_entry,previous=name+"-finish",transport="entry");assert delegated==1
    finish,done=add(name+"-next-finish","finish",return_capture(waiting,result=11),previous=name+"-next-nontls",transport="return");assert finish==0
   else:
    repeated,_=add(name+"-failed-reentry","route",routed,previous=name+"-route");assert repeated==model.code(-5)
 start=initial(seed,"exit",number=60)
 _,ready=add("exit-initialize","initialize",start)
 status,routed=add("exit-route","route",entry_capture(ready),previous="exit-initialize",transport="entry");assert status==1
 status,terminal=add("exit-finish","finish",return_capture(routed,bridge=16,result=0),previous="exit-route",transport="return");assert status==16
 status,_=add("exit-reentry","route",terminal,previous="exit-finish");assert status==model.code(-108)

 synthetic=initial(seed,"negative-base",number=39)
 _,ready=predict("initialize",synthetic,SIZES);base=entry_capture(ready)
 _,entered=predict("enter",base,SIZES)
 _,routed=predict("route",base,SIZES)
 completion=return_capture(routed,result=11)
 _,pending=predict("return_prepare",completion,SIZES)
 actual=list(pending);actual[2]=model.expected_runtime(actual[0][:160],actual[3][:4096])+actual[2][512:]
 actual[3]=changed(actual,3,72,0)[3];actual=tuple(actual)
 fixtures={"initialize_prepare":synthetic,"initialize_finish":None,"initialize":synthetic,
  "enter":base,"route":base,"route_finish":entered,"return_prepare":completion,"return_finish":actual,"finish":completion}
 _,initial_pending=predict("initialize_prepare",synthetic,SIZES)
 work_result,work=model.expected_owned("initialize",initial_pending[3][640:1664]);assert work_result==0
 with_snapshot=list(initial_pending);temp=bytearray(with_snapshot[3]);temp[640:1664]=work;with_snapshot[3]=bytes(temp);with_snapshot=tuple(with_snapshot)
 fixtures["initialize_finish"]=with_snapshot
 for operation,fixture in fixtures.items():
  add("direct-"+operation,operation,fixture,scalar=1 if operation=="route_finish" else 0)
  used=([1,3] if operation in ("initialize_prepare","initialize_finish","initialize") else [0,3] if operation=="route_finish" else [0,2,3] if operation in ("return_prepare","return_finish","finish") else [0,1,3])
  for index in used:
   for length in (0,SIZES[index]-1,SIZES[index]+1):
    lengths=list(SIZES);lengths[index]=length
    add(f"shape-{operation}-{index}-{length}",operation,fixture,lengths,scalar=1 if operation=="route_finish" else 0)
 for operation in ("initialize_prepare","initialize","enter","route"):
  fixture=fixtures[operation]
  for at in range(0,112,8):
   add(f"config-{operation}-{at}",operation,changed(fixture,1,at,model.word(fixture[1],at)^1))
 for operation in ("enter","route"):
  for at in range(0,288,8):
   add(f"witness-{operation}-{at}",operation,changed(base,3,320+at,model.word(base[3],320+at)^1))
  for at in range(0,160,8):
   add(f"entry-frame-{operation}-{at}",operation,changed(base,0,at,model.word(base[0],at)^1))
  for at,values in ((0,(0,model.MAGIC^1)),(8,(0,2)),(16,(0,2,3,4,5,6,9,10)),
   (24,(model.MASK,)),(32,(1,)),(96,(1,)),(80,(1,)),(88,(1,)),(104,(1,)),(240,(1,)),(608,(1,)),(4000,(1,)),
   (640+280,(1,3,4)),(640+304,(1,)),(640+320,(1,)),(640+328,(model.ACTIVE_GS+16,)),(640+576,(1,))):
   for value in values:add(f"current-{operation}-{at}-{value}",operation,changed(base,3,at,value))
 for at in range(0,1280,8):
  for target in (640,1920):
   add(f"return-complete-owner-drift-{target}-{at}","return_prepare",changed(completion,3,target+at,model.word(completion[3],target+at)^1))
 for at in range(0,288,8):
  add(f"return-witness-{at}","return_prepare",changed(completion,3,3200+at,model.word(completion[3],3200+at)^1))
 for bridge in (0,16,1,2,1<<32,(1<<32)|16,model.MASK):
  for operation in ("return_prepare","finish"):
   add(f"full-bridge-{operation}-{bridge}",operation,changed(completion,3,48,bridge))
 for returned in (0,16,1,1<<32,(1<<32)|16,model.MASK):
  add(f"full-dispatch-{returned}","return_finish",changed(actual,3,72,returned))
  add(f"full-initialize-{returned}","initialize_finish",with_snapshot,scalar=returned)
  add(f"full-route-{returned}","route_finish",entered,scalar=returned)
 for at in range(0,512,8):
  add(f"runtime-finish-drift-{at}","return_finish",changed(actual,2,at,model.word(actual[2],at)^1))
 for at in range(0,160,8):
  add(f"frame-finish-drift-{at}","return_finish",changed(actual,0,at,model.word(actual[0],at)^1))
  add(f"frame-route-drift-{at}","route_finish",changed(entered,0,at,model.word(entered[0],at)^1),scalar=1)
 for phase in (0,1,2,3,4,5,6,9,10):
  for operation in ("return_prepare","return_finish","route_finish"):
   fixture=fixtures[operation];add(f"phase-{operation}-{phase}",operation,changed(fixture,3,16,phase),scalar=1 if operation=="route_finish" else 0)
 # Counters are separate: legacy completion wraps, owner/capture admission does not.
 status,_=add("runtime-completion-wrap","finish",changed(completion,2,40,model.MASK));assert status==0
 _,settled=predict("return_finish",actual,SIZES)
 serial_case=entry_capture(changed(settled,3,24,model.MASK),model.frame(number=39))
 status,_=add("entry-serial-exhausted","route",serial_case);assert status==model.code(-75)
 generation_case=settled
 for at in (640+40,640+320,1920+40,1920+320):generation_case=changed(generation_case,3,at,model.MASK)
 generation_case=entry_capture(generation_case,model.frame(number=39))
 status,_=add("owner-generation-exhausted","route",generation_case);assert status==model.code(-75)
 status,_=add("initialize-ready-refusal","initialize",settled);assert status==model.code(-16)
 return rows

def fixture_sources():
 old=original.fixture_sources();result={}
 for role,raw in old.items():
  changed=raw
  replacements=(list(zip(original.SNAPSHOT[:2],model.SNAPSHOT[:2],strict=True))+[(16,0)]) if role=="snapshot" else [(original.ACTIVE_GS,model.ACTIVE_GS)]
  for before,after in replacements:
   needle=f':u64 = const() {{"value":{before}}}\n'.encode()
   target=f':u64 = const() {{"value":{after}}}\n'.encode()
   expected=2 if (role=="set" or before==16) else 1
   assert changed.count(needle)==expected,(role,before,changed.count(needle))
   changed=changed.replace(needle,target)
  assert all(token not in changed for token in (b"x86.",b"buffer.address",b"borrow.address",b"import "))
  result[role]=changed
 return result

def source_paths():
 pending=[Path(__file__).resolve(),Path(model.__file__).resolve(),Path(ordinary.__file__).resolve()]
 seen=set()
 while pending:
  path=pending.pop().resolve()
  if path in seen:continue
  assert path.is_relative_to(ROOT) and path.is_file();seen.add(path)
  for node in ast.walk(ast.parse(path.read_bytes())):
   names=[alias.name for alias in node.names] if isinstance(node,ast.Import) else [node.module] if isinstance(node,ast.ImportFrom) and node.module else []
   for name in names:
    suffix=Path(*name.split(".")).with_suffix(".py")
    for p in (ROOT/suffix,ROOT/"tools"/suffix,ROOT/"tests"/suffix):
     if p.is_file():pending.append(p)
 return sorted(set(native.source_paths())|seen)

def files(output):
 return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*")) if p.is_file() and p!=output/"report.json"}

def successful(operation,status,after):
 return status==0 or (operation in ("route","route_finish") and status==1 and model.word(after[3],16)==3) or (operation in ("finish","return_finish") and status==16 and model.word(after[3],16)==5)

def replay(report):
 output=Path(report["output"]);seed=(output/"seed.bin").read_bytes();assert len(seed)==32
 campaign=cases(seed);pointers={};finished={};allocated=set();counts={name:0 for name in OPERATIONS}
 accepted=reused=failed=owner_changed_failures=0;backing=0
 with gzip.open(output/"calls.jsonl.gz","rt") as stream:
  for case,line in zip(campaign,stream,strict=True):
   row=json.loads(line)
   for key in ("name","operation","scalar","previous","transport"):assert row[key]==case[key]
   assert row["lengths"]==list(case["lengths"]) and row["before"]==[r.hex() for r in case["before"]]
   assert len(row["pointers"])==4 and all(type(p) is int and p>0 for p in row["pointers"]) and len(set(row["pointers"]))==4
   status,after=predict(case["operation"],case["before"],case["lengths"],case["scalar"])
   assert row["result"]==status and row["after"]==[roots.Root.guarded(r).hex() for r in after]
   previous=case["previous"]
   if previous is None:assert not allocated.intersection(row["pointers"]);allocated.update(row["pointers"])
   else:
    assert row["pointers"]==pointers[previous];transport_check(finished[previous],case["before"],case["transport"]);reused+=1
   pointers[case["name"]]=row["pointers"];finished[case["name"]]=after
   counts[case["operation"]]+=1;accepted+=successful(case["operation"],status,after)
   failed+=model.word(after[3],16)==9
   owner_changed_failures+=case["operation"]=="route" and model.word(after[3],16)==9 and case["before"][3][640:1920]!=after[3][640:1920]
   backing+=sum(map(len,case["before"]))
 return dict(calls=len(campaign),calls_by_entry=counts,accepted=accepted,refused=len(campaign)-accepted,
  same_allocation_calls=reused,failed_state_observations=failed,
  data_only_provider_changes_retained_on_failure=owner_changed_failures,
  complete_backing_bytes=backing,complete_guard_bytes=len(campaign)*4*2*64,
  complete_records_replayed=len(campaign),real_privileged_provider_calls=0,guest_executions=0)

def verify(report):
 assert report["schema"]==SCHEMA and report["status"]=="PASS";output=Path(report["output"])
 assert set(report["source_inputs"])=={str(p.relative_to(ROOT)) for p in source_paths()}
 for name,row in report["source_inputs"].items():
  assert identity(ROOT/name)==row and (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes()
 receipt=report["native_report"];assert identity(receipt["path"])==receipt
 built=native.verify(json.loads(Path(receipt["path"]).read_bytes()))
 frame_report=json.loads(Path(built["frame_native_report"]["path"]).read_bytes())
 original_report=json.loads(Path(frame_report["original_native_report"]["path"]).read_bytes())
 for role,raw in fixture_sources().items():
  double=report["doubles"][role];provider=json.loads(Path(original_report["provider_reports"][role]["path"]).read_bytes())
  assert double["compiler"]==provider["compiler"]==identity(provider["compiler"]["path"])
  assert identity(double["source"]["path"])==double["source"] and Path(double["source"]["path"]).read_bytes()==raw
  assert identity(double["object"]["path"])==double["object"];payload=Path(double["object"]["path"]).read_bytes()
  for generation in range(2):
   assert (output/f"{role}-double.{generation}.stdout").read_bytes()==payload
   assert not (output/f"{role}-double.{generation}.stderr").read_bytes()
 objects=[report["doubles"][role]["object"] if role in ("snapshot","set") else built["objects"][role] for role in native.ROLES]
 assert report["objects"]==objects;raws=[]
 for row in objects:assert row==identity(row["path"]);raws.append(Path(row["path"]).read_bytes())
 directory=output/"admission"
 assert (directory/"objects.bundle").read_bytes()==prelink.bundle(raws)
 gate=prelink.inspect_order(raws,(directory/"gate-output.bin").read_bytes())
 assert gate==report["ordinary_host_graph"] and (gate["objects"],gate["records"],gate["calls"])==(9,42,18)
 assert report["library"]==identity(report["library"]["path"])
 assert ordinary.bind_shared([raws[i] for i in gate["order"]],report["library"]["path"])==report["ordinary_text_binding"]
 for row in report["tools"].values():assert identity(row["path"])==row
 assert replay(report)==report["observations"] and files(output)==report["artifacts"]
 assert report["loaded_text_reread"] is report["ordinary_fixture_identity_is_synthetic"] is True
 assert report["real_privileged_provider_calls"]==report["guest_executions"]==0
 assert report["production_runtime_qualified"] is report["actual_current_root_authority_proved"] is report["taskpair_scheduler_connected"] is False
 assert report["full_linux_acceptance"]=="HOLD"
 return report

def run(native_report,output):
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status="FAIL",output=str(output),real_privileged_provider_calls=0,guest_executions=0,
  ordinary_fixture_identity_is_synthetic=True,actual_current_root_authority_proved=False,
  production_runtime_qualified=False,taskpair_scheduler_connected=False,full_linux_acceptance="HOLD")
 try:
  receipt=identity(native_report);built=native.verify(json.loads(Path(native_report).read_bytes()))
  inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
  for name,row in inputs.items():
   p=output/"inputs"/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((ROOT/name).read_bytes())
  frame_report=json.loads(Path(built["frame_native_report"]["path"]).read_bytes())
  base=json.loads(Path(frame_report["original_native_report"]["path"]).read_bytes());doubles={}
  for role,raw in fixture_sources().items():
   provider=json.loads(Path(base["provider_reports"][role]["path"]).read_bytes())
   doubles[role]=original.compile_double(output,role+"-double",raw,provider["compiler"]["path"])
  objects=[doubles[role]["object"] if role in ("snapshot","set") else built["objects"][role] for role in native.ROLES]
  library_path=output/"ordinary-callback-host.so";ld=Path(shutil.which("ld")).resolve()
  with prelink.admitted_objects(output/"admission",[r["path"] for r in objects],[r["sha256"] for r in objects],built["core_compiler"]["path"]) as admitted:
   command=[str(ld),"-shared","-Bsymbolic","--no-undefined","-z","noexecstack","-o",str(library_path),*map(str,admitted["paths"])]
   result=subprocess.run(command,pass_fds=admitted["descriptors"],capture_output=True,timeout=60)
   (output/"link-command.json").write_text(json.dumps(command,indent=2)+"\n")
   (output/"link.stdout").write_bytes(result.stdout);(output/"link.stderr").write_bytes(result.stderr)
   assert result.returncode==0,result.stderr
   binding=ordinary.bind_shared(admitted["payloads"],library_path);gate=admitted["inventory"]
  seed=secrets.token_bytes(32);(output/"seed.bin").write_bytes(seed);campaign=cases(seed)
  parsed=elf(library_path.read_bytes());section=parsed["sections"][".text"];library=C.CDLL(str(library_path));functions={}
  names=dict(zip(OPERATIONS,(*native.author.ADMIT_EXPORTS,*native.author.EXPORTS),strict=True))
  for operation,name in names.items():
   function=getattr(library,name);words=4 if operation in ("initialize_prepare","initialize") else 5 if operation in ("initialize_finish","route_finish") else 6
   function.argtypes=[C.c_uint64]*words;function.restype=C.c_uint64;functions[operation]=function
  base_address=C.cast(functions["initialize"],C.c_void_p).value-parsed["symbols"][names["initialize"]]["value"]
  assert C.string_at(base_address+section["address"],section["size"])==section["data"]
  allocations={};finished={}
  with gzip.open(output/"calls.jsonl.gz","wt") as trace:
   for case in campaign:
    previous=case["previous"]
    if previous is None:current=tuple(roots.Root(raw) for raw in case["before"])
    else:
     current=allocations[previous]
     assert all(root.owner.raw==roots.Root.guarded(raw) for root,raw in zip(current,finished[previous],strict=True))
     transport_check(finished[previous],case["before"],case["transport"])
     for root,raw in zip(current,case["before"],strict=True):C.memmove(root.pointer,raw,len(raw))
    assert all(root.owner.raw==roots.Root.guarded(raw) for root,raw in zip(current,case["before"],strict=True))
    operation=case["operation"];indices=[1,3] if operation in ("initialize_prepare","initialize_finish","initialize") else [0,3] if operation=="route_finish" else [0,2,3] if operation in ("return_prepare","return_finish","finish") else [0,1,3]
    arguments=[value for index in indices for value in (current[index].pointer,case["lengths"][index])]
    if operation in ("initialize_finish","route_finish"):arguments.append(case["scalar"])
    returned=functions[operation](*arguments);status,expected=predict(operation,case["before"],case["lengths"],case["scalar"])
    actual=[root.owner.raw for root in current]
    row={key:case[key] for key in ("name","operation","scalar","previous","transport")}
    row.update(lengths=list(case["lengths"]),pointers=[root.pointer for root in current],
     before=[raw.hex() for raw in case["before"]],after=[raw.hex() for raw in actual],result=returned)
    trace.write(json.dumps(row,sort_keys=True)+"\n");trace.flush()
    assert returned==status,(case["name"],returned,status)
    assert actual==[roots.Root.guarded(raw) for raw in expected],case["name"]
    allocations[case["name"]]=current;finished[case["name"]]=expected
  assert C.string_at(base_address+section["address"],section["size"])==section["data"]
  report.update(status="PASS",source_inputs=inputs,native_report=receipt,doubles=doubles,objects=objects,
   ordinary_host_graph=gate,ordinary_text_binding=binding,library=identity(library_path),
   tools=dict(ld=identity(ld),decoder=identity(Path(shutil.which("objdump")).resolve())),loaded_text_reread=True)
  report["observations"]=replay(report);report["artifacts"]=files(output);verify(report)
 except BaseException as error:report.update(status="FAIL",error=repr(error));raise
 finally:(output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 return report

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("native-report","output","verify"):p.add_argument("--"+name,type=Path)
 a=p.parse_args()
 if a.verify:r=verify(json.loads(a.verify.read_bytes()))
 else:assert a.native_report and a.output;r=run(a.native_report,a.output)
 print(json.dumps(dict(status=r["status"],observations=r["observations"],real_privileged_provider_calls=0,guest_executions=0),sort_keys=True))
if __name__=="__main__":main()
