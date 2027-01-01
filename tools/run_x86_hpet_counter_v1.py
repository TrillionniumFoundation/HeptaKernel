#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute normal HPET hardware guests and replay their complete saved observations."""
from __future__ import annotations
import argparse,ctypes,hashlib,json,os,re,socket,subprocess,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions must remain enabled")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import build_x86_hpet_counter_v1 as provider
import x86_hpet_counter_v1_oracle as oracle
SCHEMA="heptakernel.x86-hpet-counter-qualification.v1"
CASES=[("pc","zero"),("pc","high64"),("q35","zero"),("q35","high64")]
EVENTS=["hpet_timer_id_out_of_range","hpet_invalid_hpet_cfg","hpet_ram_read",
 "hpet_ram_read_reading_counter","hpet_ram_read_invalid","hpet_ram_write",
 "hpet_ram_write_timer_id","hpet_ram_write_tn_cfg","hpet_ram_write_tn_cmp",
 "hpet_ram_write_invalid_tn_cmp","hpet_ram_write_invalid",
 "hpet_ram_write_counter_write_while_enabled","hpet_ram_write_counter_written"]
QEMU_BINARY_SHA="d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"
def identity(path):return provider.identity(path)
def dump(path,value):provider.write_json(path,value)
def consumers():return [identity(ROOT/name) for name in
 ["tools/run_x86_hpet_counter_v1.py","tests/x86_hpet_counter_v1_oracle.py"]]
class QMP:
 def __init__(self,path,log):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(5)
  deadline=time.monotonic()+60
  while True:
   try:self.sock.connect(str(path));break
   except (FileNotFoundError,ConnectionRefusedError):
    if time.monotonic()>deadline:raise
    time.sleep(.05)
  self.reader=self.sock.makefile("rb");self.log=Path(log).open("wb");self.serial=0
  greeting=self.receive();assert "QMP" in greeting
  self.call("qmp_capabilities")
 def record(self,direction,value):
  self.log.write((json.dumps(dict(direction=direction,monotonic_ns=time.monotonic_ns(),message=value),
    sort_keys=True,separators=(",",":"))+"\n").encode());self.log.flush()
 def receive(self):
  line=self.reader.readline()
  assert line,"QMP EOF"
  value=json.loads(line);self.record("receive",value);return value
 def call(self,name,arguments=None):
  self.serial+=1;value=dict(execute=name,id=self.serial)
  if arguments is not None:value["arguments"]=arguments
  self.record("send",value);self.sock.sendall((json.dumps(value)+"\n").encode())
  while True:
   result=self.receive()
   if "event" in result:continue
   assert result.get("id")==self.serial and "error" not in result,result
   return result["return"]
 def hmp(self,text):return self.call("human-monitor-command",{"command-line":text})
 def close(self):
  self.reader.close();self.sock.close();self.log.close()
def save_physical(qmp,address,size,path):
 result=qmp.hmp("pmemsave "+hex(address)+" "+str(size)+" "+json.dumps(str(path)))
 assert not result.strip(),result
 assert path.is_file() and path.stat().st_size==size
def run_case(output,board,seed,image,qemu):
 output.mkdir();events=output/"trace-events"
 events.write_text("\n".join(EVENTS)+"\n")
 sock=output/"qmp.sock"
 argv=[str(qemu),"-machine",board+",hpet=on,smm=off","-cpu","qemu64","-smp","1",
  "-m","64M","-accel","tcg,thread=single","-icount","shift=0,align=off,sleep=off",
  "-nodefaults","-display","none","-serial","none","-monitor","none",
  "-no-reboot","-no-shutdown","-S","-qmp","unix:"+str(sock)+",server=on,wait=off",
  "-kernel",image["image"]["path"],"-d","int","-D",str(output/"cpu-interrupts.log"),
  "-trace","events="+str(events)+",file="+str(output/"hpet-trace.log")]
 started=time.monotonic_ns()
 dump(output/"command.json",dict(argv=argv,board=board,seed=seed,started_ns=started,
   complete_native_object=True,host_privileged_subject_execution=False))
 qmp=None;process=None;phase=None
 stdout=(output/"qemu.stdout").open("wb");stderr=(output/"qemu.stderr").open("wb")
 try:
  process=subprocess.Popen(argv,stdout=stdout,stderr=stderr)
  qmp=QMP(sock,output/"qmp.jsonl")
  qmp.call("cont")
  deadline=time.monotonic()+60
  while True:
   value=qmp.hmp("xp /1gx 0x214010")
   match=re.search(r":\s*(0x[0-9a-fA-F]+)",value)
   if match:phase=int(match[1],16)
   if phase in (4,255):break
   assert process.poll() is None,"QEMU exited before completion"
   assert time.monotonic()<deadline,("guest timeout",phase)
   time.sleep(.02)
  qmp.call("stop")
  dump(output/"qmp-status.json",qmp.call("query-status"))
  (output/"cpu-registers.txt").write_text(qmp.hmp("info registers"))
  save_physical(qmp,oracle.MEMORY_BASE,oracle.MEMORY_BYTES,output/"memory.bin")
  memory=(output/"memory.bin").read_bytes()
  cap=oracle.u64(oracle.memory_read(memory,0x214040,8));count=((cap>>8)&31)+1
  for name,address in [("capabilities",0),("configuration",16),("interrupt-status",32),("counter",240)]:
   save_physical(qmp,oracle.BASE+address,8,output/("hpet-"+name+".bin"))
  for index in range(count):
   save_physical(qmp,oracle.BASE+256+32*index,8,output/f"hpet-timer-{index}.bin")
  qmp.call("quit");process.wait(timeout=15)
  assert process.returncode==0 and phase==4,(process.returncode,phase)
  return dict(status="CAPTURED",board=board,seed_name=seed,phase=phase,
    process_returncode=process.returncode,started_ns=started,finished_ns=time.monotonic_ns(),
    native_export_calls=9,returned_export_calls=9)
 finally:
  if qmp is not None:qmp.close()
  if process is not None and process.poll() is None:
   process.terminate()
   try:process.wait(timeout=5)
   except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
  stdout.close();stderr.close()
  if sock.exists():sock.unlink()
def qemu_binding(launcher,binary):
 import ast
 launcher=Path(launcher).resolve();binary=Path(binary).resolve()
 assert identity(binary)["sha256"]==QEMU_BINARY_SHA
 tree=ast.parse(launcher.read_text())
 nodes=[n for n in tree.body if isinstance(n,ast.Assign) and
   any(isinstance(t,ast.Name) and t.id=="config" for t in n.targets)]
 assert len(nodes)==1
 call=nodes[0].value
 assert isinstance(call,ast.Call) and isinstance(call.func,ast.Attribute)
 assert isinstance(call.func.value,ast.Name) and call.func.value.id=="json" and call.func.attr=="loads"
 assert len(call.args)==1
 config=json.loads(ast.literal_eval(call.args[0]))
 runtime=binary.parents[2]
 assert config["original_launcher"]==str(runtime/"run-qemu")
 assert config["module_source"]==str(runtime/"usr/lib/x86_64-linux-gnu/qemu")
 assert config["module_destination"]=="/usr/lib/x86_64-linux-gnu/qemu"
 assert config["upgrade_parents"]==["/run"]
 assert config["directory_bindings"]==[
  ["/usr/lib/x86_64-linux-gnu/qemu","/usr/lib/x86_64-linux-gnu/qemu"],["/run","/run"],["/var/run","/run"]]
 for requested,canonical in config["directory_bindings"]:
  assert Path(requested).is_dir() and str(Path(requested).resolve())==canonical
 assert len(config["checked_files"])==14
 for row in config["checked_files"]:provider.check_identity(row)
 producer=[r for r in config["checked_files"] if r["path"].endswith("/tools/prepare_hia_qualified_qemu_isolation_v1.py")]
 assert len(producer)==1 and producer[0]["sha256"]=="9ccd2bdccef29b62dc70fc99841efe30f0aa10b5f2b455c2ef9346212a6ef50f"
 manifest=json.loads((runtime/"manifest.json").read_bytes())
 assert manifest["schema"]=="heptakernel.qualified-qemu-runtime.v1"
 assert manifest["qemu_sha256"]==QEMU_BINARY_SHA
 assert (runtime/manifest["binary"]).resolve()==binary
 runtime_files=[]
 for row in manifest["files"]:
  p=runtime/row["path"]
  assert p.resolve().is_relative_to(runtime) and not p.is_symlink()
  record=identity(p)
  assert record["bytes"]==row["bytes"] and record["sha256"]==row["sha256"]
  runtime_files.append(record)
 assert identity(runtime/"run-qemu")["sha256"]==manifest["wrapper_sha256"]
 return dict(launcher=identity(launcher),binary=identity(binary),configuration=config,
  runtime_manifest=identity(runtime/"manifest.json"),runtime_files=runtime_files)
def replay(report_path):
 saved=json.loads(Path(report_path).read_bytes())
 assert saved["schema"]==SCHEMA and saved["status"]=="QUALIFIED_NORMAL_GUESTS"
 provider.check_identity(saved["build_report"])
 built=provider.verify(saved["build_report"]["path"])
 assert consumers()==saved["consumers"]
 assert qemu_binding(saved["qemu"]["launcher"]["path"],saved["qemu"]["binary"]["path"])==saved["qemu"]
 for row in saved["artifacts"]:provider.check_identity(row)
 expected=[]
 for case in saved["cases"]:
  observed=oracle.observe(built["images"][case["seed_name"]],case["path"],case["seed_name"],case["board"])
  assert observed==case["observation"]
  capture=json.loads((Path(case["path"])/"capture.json").read_bytes())
  assert capture==case["capture"]
  assert saved["freeze_monotonic_ns"]<capture["started_ns"]<capture["finished_ns"]
  expected.append((case["board"],case["seed_name"]))
 assert expected==CASES
 assert saved["guest_executions"]==4 and saved["native_export_calls"]==36
 return dict(status="SAVED_HARDWARE_SEMANTIC_REPLAY_PASS",recorded_guest_executions=4,
  recorded_native_export_calls=36,fresh_guest_executions=0,fresh_native_subject_calls=0,
  subprocess_calls=0,compiler_invocations=0,all_cases_semantically_replayed=True)
def campaign(build_report,qemu,binary,output):
 output=Path(output).absolute();assert output.resolve()==output and not output.exists()
 output.mkdir(parents=True)
 built=provider.verify(build_report)
 build_id=identity(build_report);sources=consumers();qualified=qemu_binding(qemu,binary)
 source_snapshots=output/"source-inputs"
 for row in built["source_inputs"]+sources:
  origin=Path(row["path"]);relative=origin.relative_to(ROOT)
  destination=source_snapshots/relative;destination.parent.mkdir(parents=True,exist_ok=True)
  destination.write_bytes(origin.read_bytes());destination.chmod(row["mode"])
  assert identity(origin)==row
 version=provider.command(output,"qemu-version",[qemu,"--version"])
 assert b"10.0.13" in version
 trace_help=provider.command(output,"qemu-trace-help",[qemu,"-trace","help"]).decode().splitlines()
 assert set(EVENTS)<=set(trace_help)
 frozen=time.monotonic_ns();cases=[]
 report=dict(schema=SCHEMA,status="RUNNING",build_report=build_id,consumers=sources,qemu=qualified,
   freeze_monotonic_ns=frozen,guest_executions=0,native_export_calls=0,cases=cases,
   compiler_invocations=0,host_privileged_subject_calls=0,
   production_runtime_integrated=False,cpu_accounting_connected=False,full_linux_acceptance="HOLD")
 dump(output/"report.json",report)
 try:
  for board,seed in CASES:
   case=output/(board+"-"+seed)
   capture=run_case(case,board,seed,built["images"][seed],qemu)
   dump(case/"capture.json",capture)
   report["guest_executions"]+=1;report["native_export_calls"]+=9
   observation=oracle.observe(built["images"][seed],case,seed,board)
   dump(case/"observation.json",observation)
   cases.append(dict(board=board,seed_name=seed,path=str(case),capture=capture,observation=observation))
   dump(output/"report.json",report)
  assert provider.verify(build_report)==built and identity(build_report)==build_id
  assert consumers()==sources and qemu_binding(qemu,binary)==qualified
  report["artifacts"]=[identity(p) for p in sorted(output.rglob("*")) if p.is_file() and p!=output/"report.json"]
  report["status"]="QUALIFIED_NORMAL_GUESTS"
  dump(output/"report.json",report)
  saved=noexec_replay(output/"report.json")
  dump(output/"saved-replay.json",saved)
  return report
 except BaseException:
  report["status"]="FAILED";report["failure"]=traceback.format_exc()
  dump(output/"report.json",report)
  raise
def noexec_replay(path):
 calls=[]
 def forbidden(*args,**kwargs):
  calls.append("unexpected process or target execution")
  raise AssertionError(calls[-1])
 replacements=[(subprocess,"run"),(subprocess,"Popen"),(ctypes,"CDLL"),(ctypes,"PyDLL"),(os,"system")]
 originals=[(module,name,getattr(module,name)) for module,name in replacements]
 try:
  for module,name in replacements:setattr(module,name,forbidden)
  result=replay(path);assert not calls;return result
 finally:
  for module,name,value in originals:setattr(module,name,value)
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--build-report",type=Path);parser.add_argument("--qemu",type=Path)
 parser.add_argument("--qemu-binary",type=Path);parser.add_argument("--output",type=Path)
 parser.add_argument("--replay",type=Path)
 args=parser.parse_args()
 if args.replay:
  assert not any((args.build_report,args.qemu,args.qemu_binary,args.output))
  result=noexec_replay(args.replay)
 else:
  assert all((args.build_report,args.qemu,args.qemu_binary,args.output))
  value=campaign(args.build_report.resolve(),args.qemu.resolve(),args.qemu_binary.resolve(),args.output)
  result={name:value[name] for name in ("status","guest_executions","native_export_calls",
   "compiler_invocations","host_privileged_subject_calls","cpu_accounting_connected","production_runtime_integrated")}
 print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
