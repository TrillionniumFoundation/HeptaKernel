from pathlib import Path
import ast,hashlib,json,re,shlex,subprocess,sys,time
out=Path('/data/heptakernel-284970-build/tls99-ci-validation02');out.mkdir(exist_ok=False)
files=json.loads(sys.stdin.buffer.read())
expected={".github/workflows/native-ext2-vfs-syscall.yml":[232852,"7737c00d5e1f058bf3750b0f90d13d5a8b1ee62b6c64922aa3848a3a04142a1e"],".github/workflows/native-disk-init-callback-observe.yml":[31132,"2cb68759298334c3c4cf5eadcd7bb922b9246bc9f11fb93936f730745d870626"]}
report=dict(schema='heptakernel.tls99-ci-source-validation.v1',status='RUNNING',native_executions=0,guest_executions=0,files={})
def save():(out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
try:
 assert set(files)==set(expected)
 for name,source in files.items():
  b=source.encode();size,digest=expected[name];assert len(b)==size and hashlib.sha256(b).hexdigest()==digest,(name,len(b),hashlib.sha256(b).hexdigest())
  p=out/'inputs'/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
  lines=source.splitlines();scripts=[];i=0
  while i<len(lines):
   if lines[i]=='        run: |':
    start=i+1;j=start
    while j<len(lines) and (lines[j].startswith('          ') or not lines[j].strip()):j+=1
    body='\n'.join(line[10:] if line.startswith('          ') else '' for line in lines[start:j])+'\n'
    result=subprocess.run(['/bin/bash','-n'],input=body.encode(),capture_output=True,timeout=10)
    assert result.returncode==0,result.stderr.decode();scripts.append(body);i=j
   elif lines[i].startswith('        run: '):
    body=lines[i][13:]+'\n'
    result=subprocess.run(['/bin/bash','-n'],input=body.encode(),capture_output=True,timeout=10)
    assert result.returncode==0,result.stderr.decode();scripts.append(body);i+=1
   else:i+=1
  assert scripts
  embedded=[]
  for body in scripts:
   rows=body.splitlines()
   for index,line in enumerate(rows):
    match=re.search(r"<<'([A-Z]+)'",line)
    if match and line.lstrip().startswith('python3 '):
     marker=match.group(1);end=rows.index(marker,index+1)
     code='\n'.join(rows[index+1:end])+'\n';tree=ast.parse(code)
     embedded.append((code,tree))
  assert len(embedded)==1
  code,tree=embedded[0];assertions=sum(isinstance(n,ast.Assert) for n in ast.walk(tree))
  passed=[n.args[0].value for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='passed_report' and n.args and isinstance(n.args[0],ast.Constant)]
  target_line=next(line.strip() for line in lines if line.strip().startswith('make test-native-disk-init-'))
  targets=[x for x in shlex.split(target_line[:-1]) if x.startswith('test-')]
  entry=dict(bytes=len(b),sha256=digest,shell_run_blocks=len(scripts),embedded_python_blocks=len(embedded),assertions=assertions,requested_make_targets=targets,targets=len(targets),unique_targets=len(set(targets)))
  assert len(targets)==len(set(targets))
  if name.endswith('native-ext2-vfs-syscall.yml'):
   assert len(targets)==102 and len(scripts)==24 and assertions>1307
   names=['build/disk-init-tls-get-copyout-host/report.json','build/disk-init-tls-get-binding/report.json','build/disk-init-tls-get-runtime/report.json']
   assert all(passed.count(x)==1 for x in names)
   definition=next(n.value for n in ast.walk(tree) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='report' for t in n.targets) and isinstance(n.value,ast.Call) and isinstance(n.value.func,ast.Name) and n.value.func.id=='dict' and any(k.arg=='runtime_target_count' for k in n.value.keywords))
   keys={k.arg:k.value for k in definition.keywords}
   assert ast.literal_eval(keys['requested_runtime_targets'])==targets
   assert ast.literal_eval(keys['runtime_target_count'])==102 and ast.literal_eval(keys['preserved_runtime_target_count'])==99
   assert ast.literal_eval(keys['added_runtime_targets'])==targets[-3:]
   assert len([key for key in keys if key.startswith('tls_get_')])>=8
   assert "assert get_binding['controls_by_stage'] == {'preserved-current-source103-report':3" in source
   assert "for row in get_binding['controls']" in source
   entry.update(get_reports=names,get_summary_fields=[key for key in keys if key.startswith('tls_get_')])
  else:
   assert len(targets)==7 and assertions>=119
   assert "tls_graph['object_paths'] == native['object_paths'][97:103]" in source
   assert "actual_guest_executions=30" in source and "syscall_stack_rejection_controls=179" in source
  report['files'][name]=entry;save()
 report['status']='PASS'
except BaseException as error:report.update(status='FAIL',error=repr(error));raise
finally:
 save();print(json.dumps(report))
