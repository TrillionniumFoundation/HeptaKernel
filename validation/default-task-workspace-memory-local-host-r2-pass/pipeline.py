import datetime,hashlib,json,pathlib,subprocess,sys,time,traceback
BASE=pathlib.Path('/tmp/heptakernel-ram-r2-pipeline')
BASE.mkdir(exist_ok=False);(BASE/'phases').mkdir();(BASE/'preservation').mkdir()
def ident(path):
 path=pathlib.Path(path);size=path.stat().st_size;h1=hashlib.sha1(b'blob '+str(size).encode()+b'\0');h2=hashlib.sha256();count=0
 with path.open('rb') as f:
  while True:
   b=f.read(65536)
   if not b:break
   h1.update(b);h2.update(b);count+=len(b)
 assert count==size
 return dict(path=str(path),bytes=size,sha256=h2.hexdigest(),git_blob=h1.hexdigest())
state=dict(schema='heptakernel.workspace-ram-distinct-r2-pipeline.v1',execution='distinct-ram-r2',started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),source_candidate='32b7b55f0fd7b96668c02fc1b6ea99e44662ed72',prior_r1_raw_journals_recovered=False,phases=[])
def save(name='pipeline.json'):(BASE/name).write_text(json.dumps(state,indent=2,sort_keys=True)+'\n')
save()
phases=[('prepare','/tmp/heptakernel-prepare-ram-ordinary-model-r2.py'),('host','/tmp/heptakernel-run-ram-ordinary-host-r2.py')]
for name,script in phases:
 args=[sys.executable,'-I','-S','-B',script];t=time.monotonic()
 row=dict(phase=name,command=args,source=ident(script),started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
 try:
  with (BASE/'phases'/f'{name}.stdout').open('wb') as stdout,(BASE/'phases'/f'{name}.stderr').open('wb') as stderr:
   r=subprocess.run(args,stdout=stdout,stderr=stderr,timeout=2800,check=False)
  row['returncode']=r.returncode
 except BaseException as error:
  row.update(returncode=None,error=repr(error),traceback=traceback.format_exc())
 row.update(elapsed_seconds=time.monotonic()-t,finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
 for stream in ('stdout','stderr'):
  p=BASE/'phases'/f'{name}.{stream}'
  if p.exists():row[stream]=ident(p)
 state['phases'].append(row);save()
 print(json.dumps(row,sort_keys=True),flush=True)
 if row['returncode']!=0:break
def read_optional(path):
 p=pathlib.Path(path)
 return json.loads(p.read_bytes()) if p.is_file() else None
host_path='/tmp/heptakernel-ram-host-r2/report.json';prepared_path='/tmp/heptakernel-ram-prepared-r2/report.json'
host=read_optional(host_path);prepared=read_optional(prepared_path)
host_command=read_optional('/tmp/heptakernel-ram-host-command-r2/command.json')
prepare_command=read_optional('/tmp/heptakernel-ram-prepare-command-r2/command.json')
qualification=dict(execution='distinct-ram-r2',prior_r1_raw_journals_recovered=False,
 source_candidate=state['source_candidate'],model_peer='d1d427f7a0f5109f3dfec52166f6c88357bc89bc',host_peer='6e2f782bed440ecc17ab2bdb8781bc5fd206a8e0',
 status=None if host is None else host.get('status'),host_qualified=False if host is None else host.get('host_qualified',False),
 actual_subject_calls=None if host is None else host.get('actual_subject_calls'),attempted_subject_calls=None if host is None else host.get('attempted_subject_calls'),
 complete_readback=None if host is None else host.get('complete_readback'),
 host_command=host_command,prepare_command=prepare_command,
 prepared_status=None if prepared is None else prepared.get('status'),
 source_of_values='This distinct R2 original report and closed command records, read after execution. No prior R1 runtime numbers copied.',
 runtime_qualified=False,full_linux_acceptance='HOLD')
state['qualification']=qualification;state['before_preservation_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat()
save('before-preservation.json')
groups={
 'host':'/tmp/heptakernel-ram-host-r2','prepared':'/tmp/heptakernel-ram-prepared-r2',
 'source':'/tmp/heptakernel-ram-source-complete','preflight':'/tmp/heptakernel-ram-host-preflight-r2',
 'host-command':'/tmp/heptakernel-ram-host-command-r2','prepare-command':'/tmp/heptakernel-ram-prepare-command-r2',
 'preflight-command':'/tmp/heptakernel-ram-preflight-command-r2','pipeline-phases':str(BASE/'phases')}
groups={k:v for k,v in groups.items() if pathlib.Path(v).is_dir()}
files=[
 dict(path='execution-source/prepare-ram-ordinary-model-r2.py',local_path=phases[0][1]),
 dict(path='execution-source/run-ram-ordinary-host-r2.py',local_path=phases[1][1]),
 dict(path='execution-source/preflight-ram-host-r2.py',local_path='/tmp/heptakernel-preflight-ram-host-r2.py'),
 dict(path='execution-source/pipeline-r2.py',local_path=__file__),
 dict(path='execution-source/ram-host-preflight-inputs.json',local_path='/workspace/scratch/f5e805a347a4/vm-workspace/ram-host-preflight-inputs.json'),
 dict(path='execution-source/native-reference-report.json',local_path='/tmp/heptakernel-ram-native/report.json'),
 dict(path='execution-source/native-restoration.json',local_path='/tmp/heptakernel-ram-static-recovery/restoration.json'),
 dict(path='pipeline/before-preservation.json',local_path=str(BASE/'before-preservation.json'))]
expose=[
 dict(path='host-report.json',local_path=host_path),dict(path='prepared-report.json',local_path=prepared_path),
 dict(path='preflight-report.json',local_path='/tmp/heptakernel-ram-host-preflight-r2/report.json'),
 dict(path='host-command.json',local_path='/tmp/heptakernel-ram-host-command-r2/command.json'),
 dict(path='prepare-command.json',local_path='/tmp/heptakernel-ram-prepare-command-r2/command.json'),
 dict(path='native-restoration.json',local_path='/tmp/heptakernel-ram-static-recovery/restoration.json'),
 dict(path='pipeline-before-preservation.json',local_path=str(BASE/'before-preservation.json'))]
expose=[x for x in expose if pathlib.Path(x['local_path']).is_file()]
qualification['original_report_identities']={x['path']:ident(x['local_path']) for x in expose if x['path'] in ('host-report.json','prepared-report.json','host-command.json','prepare-command.json')}
spec=dict(delivery='/tmp/heptakernel-ram-r2-delivery',archive='/tmp/heptakernel-ram-r2-complete.tar.xz',
 groups=groups,files=files,expose=expose,qualification=qualification,
 references=dict(static_evidence_commit='5aa88f2e7bc62535a4417d01729c9884495e2412',
 static_archive_sha256='5d8dace7a5e38dc86e04c91c802f202280ceccc2db8b79b2a5bd424b74a8fb26',
 prior_r1_observation_commit='ba5d4d923c4339cb1e8431787906fedf58a743b5',prior_r1_custody='incomplete; original journals not recovered'))
sp=BASE/'preservation-spec.json';sp.write_text(json.dumps(spec,indent=2,sort_keys=True)+'\n')
args=[sys.executable,'-I','-S','-B','/workspace/scratch/f5e805a347a4/vm-workspace/preserve-streaming.py',str(sp)];t=time.monotonic()
with (BASE/'preservation'/'stdout.txt').open('wb') as stdout,(BASE/'preservation'/'stderr.txt').open('wb') as stderr:
 p=subprocess.run(args,stdout=stdout,stderr=stderr,timeout=2700,check=False)
state['preservation']=dict(command=args,returncode=p.returncode,elapsed_seconds=time.monotonic()-t,stdout=ident(BASE/'preservation'/'stdout.txt'),stderr=ident(BASE/'preservation'/'stderr.txt'))
state['finished_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat();save()
print(json.dumps(state['preservation'],sort_keys=True),flush=True)
print((BASE/'preservation'/'stdout.txt').read_text(),flush=True)
if p.returncode:print((BASE/'preservation'/'stderr.txt').read_text(),flush=True)
sys.exit(0 if p.returncode==0 and len(state['phases'])==2 and all(x['returncode']==0 for x in state['phases']) else 1)
