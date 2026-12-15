import ast,hashlib,json,pathlib,re,subprocess,sys
ROOT=pathlib.Path('/workspace/scratch/f5e805a347a4/tls-continuation-root-review')
OUT=ROOT/'branch-preflight-corrected'
OUT.mkdir(exist_ok=False)
def identity(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def read(path):
 b=path.read_bytes();return b,identity(b)
inv=json.loads((ROOT/'original-inputs.json').read_bytes())
packet=json.loads((ROOT/'author-c36-inputs.json').read_bytes())
report=dict(schema='heptakernel.tls-continuation-independent-root-source-preflight.v1',status='RUNNING',author_commit=packet['author_commit'],original_source_commit=inv['original_source_commit'],python=dict(path=sys.executable,version=sys.version),original_verifier_imports=0,original_verifier_calls=0,new_compiler_executions=0,new_subject_calls=0,new_guest_boots=0,author_exact_environment_script_executed=False,ast_results=[],shell_results=[])
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
inputs={}
for name,expected in inv['modules'].items():
 path=ROOT/'original'/name;b,i=read(path);assert i==expected,(name,i,expected)
 ast.parse(b,filename=str(path));inputs[str(path)]=i;report['ast_results'].append(dict(path=name,origin='original-c36',**i))
for row in packet['files']:
 path=ROOT/'author-c36'/row['path'];b,i=read(path);assert i=={k:row[k] for k in ('bytes','sha256','git_blob')}
 inputs[str(path)]=i
 if path.suffix=='.py':
  ast.parse(b,filename=str(path));report['ast_results'].append(dict(path=row['path'],origin='author-candidate',**i))
workflow=ROOT/'author-c36/.github/workflows/native-hia-tls-owner-static-continuation.yml'
lines=workflow.read_text().splitlines(keepends=True)
blocks=[];job=None;step=None;i=0
while i<len(lines):
 line=lines[i]
 m=re.fullmatch(r'  (bindings|verify-building|verify-manifest|final-readback):\n',line)
 if m:job=m.group(1)
 if line.startswith('      - name: '):step=line[len('      - name: '):].rstrip('\n')
 if line=='        run: |\n':
  assert job and step
  i+=1;start=i+1;body=[]
  while i<len(lines) and (lines[i].startswith('          ') or not lines[i].strip()):
   body.append(lines[i][10:] if lines[i].startswith('          ') else '\n');i+=1
  raw=(''.join(body).rstrip('\n')+'\n').encode();blocks.append(dict(job=job,step=step,start_line=start,raw=raw));continue
 i+=1
assert len(blocks)==12
assert [r['job'] for r in blocks]==[j for j in ('bindings','verify-building','verify-manifest','final-readback') for _ in range(3)]
parser=pathlib.Path('/bin/bash').resolve();report['bash_parser']=dict(path=str(parser),**read(parser)[1])
for n,row in enumerate(blocks):
 p=OUT/f'{n:02d}-{row["job"]}.sh';p.write_bytes(row['raw']);assert p.read_bytes()==row['raw']
 command=[str(parser),'--noprofile','--norc','-n',str(p)]
 r=subprocess.run(command,input=b'',stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
 (OUT/f'{n:02d}.stdout').write_bytes(r.stdout);(OUT/f'{n:02d}.stderr').write_bytes(r.stderr)
 report['shell_results'].append(dict(job=row['job'],step=row['step'],source_line=row['start_line'],source=identity(row['raw']),command=command,returncode=r.returncode,stdout=identity(r.stdout),stderr=identity(r.stderr),shell_body_executed=False,github_expressions_evaluated=False))
 assert r.returncode==0,(n,r.stderr)
assert len(report['ast_results'])==231
assert all(read(pathlib.Path(p))[1]==identity for p,identity in inputs.items())
report.update(status='SOURCE_PREFLIGHT_PASS',complete_input_readback=True,ast_count=231,shell_count=12,original_c36_inputs=229,whole_image_static_pass=False,runtime_qualified=False)
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:report[k] for k in ('status','author_commit','ast_count','shell_count','original_c36_inputs','original_verifier_imports','new_subject_calls','new_guest_boots')},sort_keys=True))
