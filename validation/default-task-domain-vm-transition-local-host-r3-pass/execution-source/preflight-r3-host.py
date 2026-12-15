import ast,hashlib,json,pathlib,re,subprocess,sys,traceback
W=pathlib.Path('/workspace/scratch/f5e805a347a4/vm-workspace')
ROOT=pathlib.Path('/tmp/heptakernel-r3-source')
OUT=pathlib.Path('/tmp/heptakernel-r3-host-preflight')
OUT.mkdir(exist_ok=False)
def ident(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def save(name,value):
 (OUT/name).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
packet=json.loads((W/'r3-host-inputs.json').read_bytes())
built=json.loads(pathlib.Path('/tmp/heptakernel-r3-native/report.json').read_bytes())
report=dict(schema='heptakernel.r3-ordinary-host-root-source-preflight.v1',status='RUNNING',candidate=packet['candidate'],static_source=packet['static_source'],subject_calls=0,guest_calls=0,compiler_calls=0,materialized=[],ast=[],function_comparisons=[],shells=[],embedded_python=[])
save('report.json',report)
try:
 for row in packet['files']:
  p=ROOT/row['path'];b=row['content'].encode();expected={k:row[k] for k in ('bytes','sha256','git_blob')};assert ident(b)==expected,row['path']
  if row['path'] in built['source_inputs']:
   old=built['source_inputs'][row['path']];assert len(b)==old['bytes'] and hashlib.sha256(b).hexdigest()==old['sha256'],('native input mutation refused',row['path'])
  p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);assert ident(p.read_bytes())==expected
  report['materialized'].append(dict(path=row['path'],**expected))
  if p.suffix=='.py':
   ast.parse(b,filename=str(p));report['ast'].append(dict(path=row['path'],**expected))
 for before in packet['baseline']:
  after=(ROOT/before['path']).read_text();old=before['content']
  def functions(text):
   return {node.name:ast.get_source_segment(text,node) for node in ast.parse(text).body if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef))}
  a,b=functions(old),functions(after);assert a==b,before['path']
  report['function_comparisons'].append(dict(path=before['path'],complete_functions_and_classes=len(a),all_byte_equal=True))
 wf=ROOT/'.github/workflows/native-default-task-domain-vm-transition-behavior.yml'
 compile_wf=ROOT/'.github/workflows/native-default-task-domain-vm-transition-compile.yml'
 def sections(text):
  starts=list(re.finditer(r'^      - name: (.+)$',text,re.M))
  return {m[1]:text[m.start():starts[i+1].start() if i+1<len(starts) else len(text)] for i,m in enumerate(starts)}
 a,b=sections(wf.read_text()),sections(compile_wf.read_text());static=[]
 for name in packet['static_steps']:
  assert a[name]==b[name],name;static.append(dict(name=name,**ident(a[name].encode())))
 report['complete_static_steps']=static;assert len(static)==6
 outside=wf.read_text()
 for name in packet['static_steps']:
  assert outside.count(a[name])==1;outside=outside.replace(a[name],'')
 assert ident(outside.encode())['bytes']==36759 and ident(outside.encode())['sha256']=='09a7b73a96b560a36cfd86136f1b89bd84b7b0fb749a0b93cbb577234d8b50d4'
 report['outside_static_steps']=ident(outside.encode())
 lines=wf.read_text().splitlines(keepends=True);blocks=[];i=0
 while i<len(lines):
  if lines[i]=='        run: |\n':
   i+=1;body=[]
   while i<len(lines) and (lines[i].startswith('          ') or not lines[i].strip()):
    body.append(lines[i][10:] if lines[i].startswith('          ') else '\n');i+=1
   blocks.append(''.join(body));continue
  i+=1
 assert len(blocks)==10,len(blocks)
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
   assert j<len(shell_lines),(n,terminator);source=''.join(body);ast.parse(source,filename=f'{wf}:{n}:{terminator}')
   report['embedded_python'].append(dict(shell=n,terminator=terminator,**ident(source.encode())));j+=1
 assert len(report['embedded_python'])==9,len(report['embedded_python'])
 sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
 import test_default_task_domain_vm_transition as host
 host.verify_model_inputs()
 assert host.object_pins()==packet['actual_static_objects']
 binding=host.native.source_binding();assert binding==built['binding']
 actual={str(p.relative_to(ROOT)) for p in host.native.source_paths()}
 expected=set(built['source_inputs'])
 report['native_source_membership']=dict(expected_count=len(expected),actual_count=len(actual),added=sorted(actual-expected),missing=sorted(expected-actual))
 assert actual==expected,report['native_source_membership']
 host.native.verify_sources(built)
 report.update(status='SOURCE_PREFLIGHT_PASS',model_identity_check=True,all_eight_fixed_pins_match_prior_actual_measurement=True,native_binding_equal=True,native_sources_reread=len(expected),python=dict(path=sys.executable,version=sys.version))
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
finally:
 save('report.json',report)
print(json.dumps(dict(status=report['status'],python_sources=len(report['ast']),complete_static_steps=len(report['complete_static_steps']),shell_blocks=len(report['shells']),embedded_python=len(report['embedded_python']),unchanged_function_modules=len(report['function_comparisons']),native_sources=report['native_sources_reread'],subject_calls=0)),flush=True)
