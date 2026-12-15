import ast,hashlib,json,pathlib,re,subprocess,sys,tarfile,traceback
W=pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace')
ROOT=pathlib.Path('/tmp/heptakernel-ram-source-complete');ROOT.mkdir(exist_ok=False)
OUT=pathlib.Path('/tmp/heptakernel-ram-preflight-complete');OUT.mkdir(exist_ok=False)
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def save(n,d):(OUT/n).write_text(json.dumps(d,indent=2,sort_keys=True)+'\n')
packet=json.loads((W/'ram-build-inputs-complete.json').read_bytes());report=dict(schema='heptakernel.workspace-memory-root-source-preflight.v1',status='RUNNING',source_candidate=packet['candidate'],new_subject_calls=0,new_compiler_calls=0,new_guest_boots=0,source_files=[],ast_sources=[],shells=[],embedded_python=[])
save('report.json',report)
try:
 with tarfile.open('/tmp/heptakernel-r3-recovered.tar.xz','r:xz') as tf:
  manifest=json.loads(tf.extractfile('MANIFEST.json').read())
  for row in manifest['files']:
   if not row['path'].startswith('source-snapshot/'):continue
   raw=tf.extractfile(row['path']).read();assert ident(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')}
   p=ROOT/row['path'].split('/',1)[1];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);assert p.read_bytes()==raw
 for row in packet['files']:
  raw=row['content'].encode();assert ident(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')}
  p=ROOT/row['path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);assert p.read_bytes()==raw
 for p in sorted(ROOT.rglob('*.py')):
  raw=p.read_bytes();ast.parse(raw,filename=str(p));report['ast_sources'].append(dict(path=p.relative_to(ROOT).as_posix(),**ident(raw)))
 sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
 import default_task_workspace_memory_build_support as native
 report['source_binding']=native.source_binding()
 for p in native.source_paths():
  raw=p.read_bytes();report['source_files'].append(dict(path=p.relative_to(ROOT).as_posix(),**ident(raw)))
 wf=ROOT/'.github/workflows/native-default-task-workspace-memory-compile.yml';lines=wf.read_text().splitlines(keepends=True);blocks=[];i=0
 while i<len(lines):
  if lines[i]=='        run: |\n':
   i+=1;body=[]
   while i<len(lines) and (lines[i].startswith('          ') or not lines[i].strip()):
    body.append(lines[i][10:] if lines[i].startswith('          ') else '\n');i+=1
   blocks.append(''.join(body));continue
  i+=1
 for n,text in enumerate(blocks):
  p=OUT/f'{n:02d}.sh';p.write_text(text);cmd=['/bin/bash','--noprofile','--norc','-n',str(p)]
  result=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
  (OUT/f'{n:02d}.stdout').write_bytes(result.stdout);(OUT/f'{n:02d}.stderr').write_bytes(result.stderr);report['shells'].append(dict(command=cmd,returncode=result.returncode,source=ident(text.encode()),stdout=ident(result.stdout),stderr=ident(result.stderr)));assert result.returncode==0
  ls=text.splitlines(keepends=True);j=0
  while j<len(ls):
   m=re.search(r"python3\b[^\n]*<<['\"]?(PY[A-Z_]*)['\"]?\s*$",ls[j])
   if not m:j+=1;continue
   term=m[1];j+=1;body=[]
   while j<len(ls) and ls[j].rstrip('\n')!=term:body.append(ls[j]);j+=1
   assert j<len(ls);src=''.join(body);ast.parse(src,filename=f'{wf}:{n}:{term}');report['embedded_python'].append(dict(shell=n,terminator=term,**ident(src.encode())));j+=1
 assert len(blocks)==7 and len(report['embedded_python'])==6,(len(blocks),len(report['embedded_python']))
 report.update(status='SOURCE_PREFLIGHT_PASS',complete_source_binding_returned=True,python=dict(path=sys.executable,version=sys.version))
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
finally:save('report.json',report)
print(json.dumps(dict(status=report['status'],ast_sources=len(report['ast_sources']),bound_source_files=len(report['source_files']),shells=len(report['shells']),embedded_python=len(report['embedded_python']),new_subject_calls=0),sort_keys=True),flush=True)
