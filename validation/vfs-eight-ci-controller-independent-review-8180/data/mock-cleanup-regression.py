#!/usr/bin/env python3
"""Pure-data regression: no Popen, real signals, real sleeps, or subject execution."""
import ast, hashlib, json, types
from pathlib import Path

ROOT=Path("/tmp/heptakernel-8180-controller-cleanup-peer-01")
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
      "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def need(ok,message):
    if not ok: raise ValueError(message)
class TimeoutExpired(Exception): pass
class Clock:
    def __init__(self): self.now=0.0
    def monotonic(self): return self.now
    def sleep(self,duration):
        need(0<=duration<=0.025,"bounded mock poll")
        self.now+=duration
class Process:
    pid=27182
    def __init__(self,cfg,clock):
        self.cfg,self.clock=cfg,clock
        self.returncode=0 if cfg.get("already_gone") else None
        self.killed=False;self.race=False;self.waits=[]
    def wait(self,timeout):
        self.waits.append(timeout)
        if self.returncode is not None: return self.returncode
        self.clock.now+=timeout
        if self.killed and self.cfg.get("poll_race"): self.race=True
        raise TimeoutExpired()
    def poll(self):
        if self.race: self.returncode=-9
        return self.returncode
class MockOS:
    def __init__(self,cfg,process):
        self.cfg,self.process=cfg,process
        self.group_alive=not cfg.get("already_gone")
        self.calls=[]
    def killpg(self,pid,sig):
        need(pid==self.process.pid,"only recorded original PGID")
        self.calls.append([pid,sig])
        if not self.group_alive: raise ProcessLookupError()
        if sig==0: return
        if sig==15:
            if self.cfg.get("term_leader"): self.process.returncode=-15
            if self.cfg.get("term_group"): self.group_alive=False
        elif sig==9:
            self.process.killed=True
            if self.cfg.get("kill_leader"): self.process.returncode=-9
            if self.cfg.get("kill_group"): self.group_alive=False
        else: raise ValueError("unexpected mock signal")
def selected(source):
    tree=ast.parse(source)
    funcs=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=="stop_group"]
    need(len(funcs)==1,"one exact selected function")
    return compile(ast.Module(body=funcs,type_ignores=[]),"<mock-only-stop-group>","exec")
def exercise(code,cfg):
    clock=Clock();process=Process(cfg,clock);os_mock=MockOS(cfg,process)
    ns={"need":need,"time":clock,"os":os_mock,
      "signal":types.SimpleNamespace(SIGTERM=15,SIGKILL=9),
      "subprocess":types.SimpleNamespace(TimeoutExpired=TimeoutExpired)}
    exec(code,ns)
    row={};error=None
    try: ns["stop_group"](process,"authored_mock_case",row)
    except BaseException as exc: error={"type":type(exc).__name__,"message":str(exc)}
    return ns,row,error,clock,process,os_mock
old=(ROOT/"original-controller.py.in").read_bytes()
new=(ROOT/"proposed-controller.py.in").read_bytes()
need(identity(old)["git_blob"]=="2995098af4a476cf963471ac882f59f08eff3e68","original full source")
need(identity(new)["git_blob"]=="cf884f84e3edc0e9756e1c56ab3c49c9cbbdf074","candidate full source")
old_code,new_code=selected(old),selected(new)
cases=[
 ("already absent",{"already_gone":True},True),
 ("TERM completes",{"term_leader":True,"term_group":True},True),
 ("leader gone before writer",{"term_leader":True,"kill_group":True},True),
 ("KILL required",{"kill_leader":True,"kill_group":True},True),
 ("group remains after KILL",{"term_leader":True},False),
 ("leader and group remain",{},False),
 ("wait timeout then poll reaps",{"poll_race":True},False),
 ("separate session outside original PGID",{"already_gone":True,"separate_session_alive":True},True)]
observations=[]
for name,cfg,success in cases:
    ns,row,error,clock,process,os_mock=exercise(new_code,cfg)
    need((error is None)==success,"expected case result "+name)
    need(clock.now<=7.000001,"unchanged seven-second cleanup envelope")
    note=row["termination_observation"]
    need(note["nested_session_custody_qualified"] is False,"no cross-session custody claim")
    if success:
        need(note["leader_reaped"] is True and note["original_group_quiescent"] is True,
             "both positive completion guards")
    if cfg.get("poll_race"):
        need(note["leader_reaped"] is True and note["leader_exit_code"]==-9,
             "truthful reaping receipt after timeout/poll race")
    signal_count=len(os_mock.calls);time_before=clock.now;again=None
    try: ns["stop_group"](process,"second_mock_call",row)
    except BaseException as exc: again=type(exc).__name__
    need(len(os_mock.calls)==signal_count and clock.now==time_before,"no automatic cleanup retry")
    need((again is None)==success,"idempotent success or preserved incomplete rejection")
    observations.append({"name":name,"expected_success":success,"error":error,"receipt":row,
      "mock_elapsed":clock.now,"mock_calls":os_mock.calls,"waits":process.waits,
      "separate_UID1000_export_gate_still_required":True})
old_result=exercise(old_code,{"term_leader":True})
need(old_result[2] is None and old_result[5].group_alive,"original boundary counterexample")
result={"schema":"heptakernel.vfs-eight-controller-cleanup-mock-regression.v1",
 "status":"PASS_AUTHORED_DATA_ONLY","original":identity(old),"candidate":identity(new),
 "cases":observations,"positive_case_count":5,"negative_case_count":3,
 "second_call_checks":8,"original_counterexample_preserved":{
   "returns_without_group_confirmation":True,"mock_group_still_alive":True,
   "mock_calls":old_result[5].calls},
 "actual_Popen_calls":0,"actual_signals":0,"actual_sleeps":0,
 "original_HIA_compiler_calls":0,"linker_calls":0,"Analyzer_calls":0,
 "actual_process_cleanup_qualification":None,
 "source_AST_parsed":True,"only_selected_stop_group_executed_with_mock_globals":True}
out=ROOT/"mock-regression.json"
with out.open("xb") as stream: stream.write((json.dumps(result,sort_keys=True,indent=2)+"\n").encode())
print(json.dumps({"status":result["status"],"cases":len(observations),"result":identity(out.read_bytes())},sort_keys=True))
