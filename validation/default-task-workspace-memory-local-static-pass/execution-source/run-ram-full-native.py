import datetime,hashlib,json,pathlib,subprocess,sys,time,traceback
ROOT=pathlib.Path('/tmp/heptakernel-ram-source-complete')
OUT=pathlib.Path('/tmp/heptakernel-ram-native')
COMMAND=pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace/ram-native-command')
BASE=pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace/source/build')
COMMAND.mkdir(exist_ok=False)
binding=json.loads(pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace/ram-source-git-binding.json').read_bytes())
assert binding['status']=='PASS' and len(binding['files'])==173
for row in binding['files']:
 data=(ROOT/row['path']).read_bytes()
 assert len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256']
 assert hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()==row['git_blob']
args=[sys.executable,'-I','-S','-B',str(ROOT/'tests/default_task_workspace_memory_build_support.py'),'--output',str(OUT),'--core-compiler',str(BASE/'core-compiler/native-compiler'),'--views-compiler-dir',str(BASE/'link-views-compiler'),'--disjoint-compiler-dir',str(BASE/'link-disjoint-compiler')]
record=dict(schema='heptakernel.workspace-ram-full-native-command.v1',candidate='643a51ca73a87a8327b30503228314e295f80972',peer='b79f7025e86f0b6459cd854a6fa42f4ba603ea48',source_basis_commit=binding['base_commit'],source_files_verified=173,command=args,cwd=str(ROOT),started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),status='RUNNING',scope='Complete original producer compilation and static admission; no subject-library loading, subject entry calls, physical page access or guest. Original compiler and original gate loader execute.',fixed_stack=dict(bytes=65536,safety_factor=3,margin=4096,return_bytes=8))
def save():
 (COMMAND/'command.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
save();start=time.monotonic();code=None
try:
 with (COMMAND/'stdout.txt').open('wb') as out,(COMMAND/'stderr.txt').open('wb') as err:
  result=subprocess.run(args,cwd=ROOT,stdout=out,stderr=err,timeout=2700,check=False)
 code=result.returncode;record.update(status='PASS' if code==0 else 'FAIL',returncode=code)
except BaseException as error:
 record.update(status='ERROR',error=repr(error))
 (COMMAND/'exception.txt').write_text(traceback.format_exc())
 raise
finally:
 record.update(finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),elapsed_seconds=time.monotonic()-start)
 for name in ('stdout.txt','stderr.txt','exception.txt'):
  p=COMMAND/name
  if p.exists():
   b=p.read_bytes();record[name]=dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
 save()
print(json.dumps(dict(status=record['status'],returncode=code,elapsed_seconds=record['elapsed_seconds'],stdout=(COMMAND/'stdout.txt').read_text(),stderr=(COMMAND/'stderr.txt').read_text()),sort_keys=True),flush=True)
sys.exit(code if code is not None else 1)
