#!/usr/bin/env python3
"""Run the retained pure saved reader while denying the original task workspace."""
import hashlib,json,os,pathlib,runpy,sys
BASE=pathlib.Path('/home/qq/heptakernel-b6dee9659703')
DEST=BASE/'exec-capture-prepare-portable-r1'
READER=DEST/'repo/tests/replay_disk_init_exec_capture_prepare_v1.py'
OUT=DEST/'portable-replay-r1.json'
MAN=DEST/'manifest.json'
denied=[]
def audit(event,args):
 if event!='open' or not args or not isinstance(args[0],(str,bytes,os.PathLike)): return
 p=os.path.abspath(os.fsdecode(args[0]))
 b=str(BASE);d=str(DEST)
 if (p==b or p.startswith(b+'/')) and not (p==d or p.startswith(d+'/')):
  denied.append({'event':event,'path':p})
  raise PermissionError('original task workspace is denied during portable saved replay')
sys.addaudithook(audit)
probe=BASE/'exec-capture-prepare-host-r1/report.json'
try: probe.read_bytes()
except PermissionError: pass
else: raise AssertionError('workspace-denial probe did not reject')
assert len(denied)==1
sys.argv=[str(READER),'--manifest',str(MAN),'--host-report',str(probe),'--output',str(OUT)]
try: runpy.run_path(str(READER),run_name='__main__')
except SystemExit as exc:
 if exc.code not in (None,0): raise
result=json.loads(OUT.read_bytes())
assert result['status']=='PASS'
assert result['new_native_calls']==result['new_guest_executions']==result['new_subprocesses']==0
assert result['original_actual_ordinary_calls']==229
assert result['tamper_controls']['rejected']==23
assert len(denied)==1,'reader attempted to access original task workspace'
def receipt(p):
 data=p.read_bytes()
 return {'path':str(p),'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}
report={'schema':'heptakernel.exec-capture-prepare-portable-verification.v1','status':'PASS',
 'archive':{'bytes':65965144,'sha256':'4e685ef7b95163fbbdb525c81acf83013cd5e72535def79c5bd2ba005a9d15ec'},
 'manifest':receipt(MAN),'reader':receipt(READER),'runner':receipt(pathlib.Path(__file__)),
 'replay':receipt(OUT),'original_workspace_reads_denied':True,'explicit_denial_probe':denied,
 'reader_original_workspace_read_attempts':0,'retained_records_checked':229,
 'tamper_controls_rejected':23,'new_native_calls':0,'new_guest_executions':0,'new_subprocesses':0,
 'scope':'Retained pure saved reader and source only. Original paths are archive catalog keys. The preflight denied-open probe is separate from the reader; no original workspace file was read during replay.'}
p=DEST/'portable-verification-r1.json'
with p.open('x') as f:json.dump(report,f,indent=2,sort_keys=True);f.write('\n')
print(json.dumps({'portable_verification':receipt(p),'status':'PASS','records':229,'controls':23,'denied_probe':1,'new_native_calls':0},sort_keys=True))
