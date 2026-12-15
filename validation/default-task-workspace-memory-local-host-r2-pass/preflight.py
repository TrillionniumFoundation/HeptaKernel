import ast,hashlib,json,pathlib,re,subprocess,sys,traceback
W=pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace')
ROOT=pathlib.Path('/tmp/heptakernel-ram-source-complete')
OUT=pathlib.Path('/tmp/heptakernel-ram-host-preflight-r2')
OUT.mkdir(exist_ok=False)
def ident(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def save():
 (OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
packet=json.loads((W/'ram-host-preflight-inputs.json').read_bytes())
built=json.loads(pathlib.Path('/tmp/heptakernel-ram-native/report.json').read_bytes())
report=dict(schema='heptakernel.workspace-ram-ordinary-host-root-preflight.v1',status='RUNNING',source_candidate=packet['source_candidate'],model_peer=packet['model_peer'],base_commit=packet['base_commit'],subject_calls=0,compiler_calls=0,guest_calls=0,materialized=[],ast=[],shells=[],embedded_python=[],unchanged_helpers=[])
save()
try:
 for row in packet['files']:
  p=ROOT/row['path'];b=row['content'].encode();expected={k:row[k] for k in ('bytes','sha256','git_blob')}
  assert ident(b)==expected,row['path']
  if row['path'] in built['source_inputs']:
   old=built['source_inputs'][row['path']];assert len(b)==old['bytes'] and hashlib.sha256(b).hexdigest()==old['sha256'],row['path']
  if p.exists():assert p.read_bytes()==b,('refusing existing source mutation',row['path'])
  else:p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
  assert ident(p.read_bytes())==expected;report['materialized'].append(dict(path=row['path'],**expected))
  if p.suffix=='.py':
   ast.parse(b,filename=str(p));report['ast'].append(dict(path=row['path'],**expected))
 host_source=(ROOT/'tests/test_default_task_workspace_memory.py').read_text()
 definitions={n.name:ast.get_source_segment(host_source,n).encode() for n in ast.parse(host_source).body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
 wanted=packet['template_evidence']['same_top_level_functions']
 wanted=wanted+[x['candidate']|dict(name=x['name']) for x in packet['template_evidence']['classes'] if x['unchanged']]
 assert len(wanted)==22
 for row in wanted:
  actual=ident(definitions[row['name']])
  assert actual==dict(bytes=row['bytes'],sha256=row['sha256'],git_blob=row['git_blob_sha1']),row['name']
  report['unchanged_helpers'].append(dict(name=row['name'],**actual))
 wf=ROOT/'.github/workflows/native-default-task-workspace-memory-behavior.yml'
 lines=wf.read_text().splitlines(keepends=True);blocks=[];i=0
 while i<len(lines):
  if lines[i]=='        run: |\n':
   i+=1;body=[]
   while i<len(lines) and (lines[i].startswith('          ') or not lines[i].strip()):
    body.append(lines[i][10:] if lines[i].startswith('          ') else '\n');i+=1
   blocks.append(''.join(body));continue
  i+=1
 assert len(blocks)==12,len(blocks)
 for n,text in enumerate(blocks):
  p=OUT/f'{n:02d}.sh';p.write_text(text)
  command=['/bin/bash','--noprofile','--norc','-n',str(p)]
  result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False,env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'})
  (OUT/f'{n:02d}.stdout').write_bytes(result.stdout);(OUT/f'{n:02d}.stderr').write_bytes(result.stderr)
  report['shells'].append(dict(command=command,returncode=result.returncode,source=ident(text.encode()),stdout=ident(result.stdout),stderr=ident(result.stderr)))
  assert result.returncode==0,(n,result.stderr)
  shell_lines=text.splitlines(keepends=True);j=0
  while j<len(shell_lines):
   m=re.search(r"python3\b[^\n]*<<['\"]?(PY[A-Z_]*)['\"]?\s*$",shell_lines[j])
   if not m:j+=1;continue
   terminator=m[1];j+=1;body=[]
   while j<len(shell_lines) and shell_lines[j].rstrip('\n')!=terminator:
    body.append(shell_lines[j]);j+=1
   assert j<len(shell_lines),(n,terminator)
   source=''.join(body);ast.parse(source,filename=f'{wf}:{n}:{terminator}')
   (OUT/f'{n:02d}-{len(report["embedded_python"]):02d}.py').write_text(source)
   report['embedded_python'].append(dict(shell=n,terminator=terminator,**ident(source.encode())));j+=1
 sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
 import test_default_task_workspace_memory as host
 host.verify_model_inputs()
 assert host.object_pins()==packet['actual_static_objects']
 assert host.native.source_binding()==built['binding']
 paths=host.native.source_paths();actual={str(p.relative_to(ROOT)) for p in paths};expected=set(built['source_inputs'])
 assert actual==expected and len(expected)==173,(sorted(actual-expected),sorted(expected-actual))
 host.native.verify_sources(built)
 report.update(status='SOURCE_PREFLIGHT_PASS',complete_static_steps=host.verify_static_workflow_inheritance(),all_three_fixed_pins_match_actual_prior_static=True,native_binding_equal=True,native_sources_reread=len(expected),python=dict(path=sys.executable,version=sys.version))
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
finally:save()
print(json.dumps(dict(status=report['status'],python_sources=len(report['ast']),unchanged_helpers=len(report['unchanged_helpers']),shell_blocks=len(report['shells']),embedded_python=len(report['embedded_python']),static_steps=len(report['complete_static_steps']),native_sources=report['native_sources_reread'],subject_calls=0)),flush=True)
