#!/usr/bin/env python3
"""Exercise only driver process cleanup with harmless owned Python children."""
import ast
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

BASE=Path(__file__).resolve().parent
SOURCE=BASE/'run-owned-formatter.py'
OUT=BASE/'lifecycle-check116'
OUT.mkdir(parents=True,exist_ok=False)
raw=SOURCE.read_bytes();tree=ast.parse(raw)
assert hashlib.sha256(raw).hexdigest()=='c0e5cdd26f85e368a80aac357e6746f6905a1928c2e40030b25c9c27682863c2'
names={'identity','finish_process_group','execute_phase'}
nodes=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in names]
assert len(nodes)==3
namespace=dict(Path=Path,hashlib=hashlib,json=json,os=os,signal=signal,
    subprocess=subprocess,time=time,ROOT=OUT)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(SOURCE),'exec'),namespace)
cases=[]
for label in ['success','save-error-after-spawn','timeout','non-timeout-wait-error','termination-race']:
    phase=dict(label=label,pid=None,status='STARTING');calls=[0];created=[]
    commands=OUT/label;commands.mkdir()
    def save():
        calls[0]+=1
        if label=='save-error-after-spawn' and calls[0]==1:
            assert phase['pid'] is not None
            raise OSError('injected evidence-write failure after Popen')
    def popen(*args,**kwargs):
        process=subprocess.Popen(*args,**kwargs);created.append(process)
        if label=='non-timeout-wait-error':
            class Wrapper:
                pid=process.pid
                def poll(self):return process.poll()
                def wait(self,*args,**kwargs):raise RuntimeError('injected wait error')
            return Wrapper()
        return process
    def killpg(pgid,sig):
        if label=='termination-race' and sig==signal.SIGTERM:
            os.killpg(pgid,sig);created[0].wait(timeout=2)
            raise ProcessLookupError('injected exit before signal result observed')
        return os.killpg(pgid,sig)
    namespace['subprocess']=SimpleNamespace(Popen=popen,TimeoutExpired=subprocess.TimeoutExpired)
    namespace['os']=SimpleNamespace(killpg=killpg)
    code="print('owned harmless child complete',flush=True)" if label=='success' else "import time; print('owned harmless child waiting',flush=True); time.sleep(60)"
    spec=dict(label=label,argv=[sys.executable,'-I','-S','-B','-c',code],
        timeout_seconds=2 if label in ['success','save-error-after-spawn','non-timeout-wait-error'] else 0.1)
    error=None
    try:namespace['execute_phase'](spec,phase,commands,save,None)
    except BaseException as failure:error=repr(failure)
    assert len(created)==1
    process=created[0]
    try:
        assert phase['termination']['status']=='TERMINAL_CONFIRMED',phase
        assert process.poll() is not None and phase['returncode']==process.returncode,phase
        try:os.killpg(process.pid,0)
        except ProcessLookupError:pass
        else:raise AssertionError('owned process group survived')
        assert phase['status']==('PASS' if label=='success' else 'FAIL'),phase
        assert (error is None)==(label=='success')
        assert (commands/(label+'.exit')).read_text()==str(process.returncode)+'\n'
        if label in ['timeout','termination-race']:assert phase['wall_timeout'] is True
        if label=='termination-race':
            assert any(row['outcome']=='GROUP_ALREADY_ABSENT' for row in phase['termination']['signals'])
        cases.append(dict(label=label,observed_error=error,save_calls=calls[0],phase=phase))
    finally:
        if process.poll() is None:
            os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=2)
report=dict(schema='heptakernel.local-driver-lifecycle-check.v1',status='OWNED_PROCESS_LIFECYCLE_PASS',
    driver=namespace['identity'](SOURCE),full_driver_executions=0,driver_helper_functions_executed=3,
    harmless_Python_processes_started=len(cases),all_leaders_reaped=True,all_owned_process_groups_absent=True,
    HIA_compiler_executions=0,C_compiler_executions=0,formatter_entries=0,Linux_reference_calls=0,
    guest_executions=0,cases=cases)
(OUT/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status=report['status'],harmless_Python_processes_started=len(cases),
    report=namespace['identity'](OUT/'report.json'),all_groups_absent=True),sort_keys=True))
