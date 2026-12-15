from pathlib import Path
import ast,hashlib,json,re,subprocess
R=Path('/workspace/scratch/f5e805a347a4/r2-host-source-review')
packet=json.loads((R/'review-inputs.json').read_bytes());files=[]
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
python=[]
for row in packet['files']:
 p=R/row['path'];b=p.read_bytes();assert ident(b)=={k:row[k] for k in ('bytes','sha256','git_blob')}
 if p.suffix=='.py':ast.parse(b,filename=row['path']);python.append(row['path'])
 files.append(dict(path=row['path'],**ident(b)))
p=R/'.github/workflows/native-default-task-domain-vm-transition-behavior.yml';s=p.read_text();py=[];shell=[]
for m in re.finditer(r"(?m)^          python3[^\n]*<<'([A-Za-z_][A-Za-z_0-9]*)'[^\n]*\n",s):
 end=s.index('\n          '+m.group(1),m.end());body='\n'.join(line[10:] if line.startswith('          ') else line for line in s[m.end():end].splitlines())
 ast.parse(body,filename='workflow-python-'+str(len(py)));py.append(ident(body.encode()))
for m in re.finditer(r'(?m)^        run: \|\n',s):
 end=re.search(r'(?m)^      - ',s[m.end():]);stop=m.end()+end.start() if end else len(s)
 body='\n'.join(line[10:] for line in s[m.end():stop].splitlines() if line.startswith('          '))+'\n'
 r=subprocess.run(['/bin/bash','-n'],input=body.encode(),capture_output=True)
 assert r.returncode==0,r.stderr.decode();shell.append(ident(body.encode()))
assert (len(python),len(py),len(shell))==(5,9,10),(len(python),len(py),len(shell))
host=(R/'tests/test_default_task_domain_vm_transition.py').read_text()
assert len(re.findall(r'(?m)^[A-Z_]+_SHA256 = "PENDING"$',host))==8
result=dict(schema='heptakernel.vm-r2-host-source-preflight.v1',status='SOURCE_SYNTAX_PASS_NOT_EXECUTED',author_commit=packet['author_commit'],files=files,python_files_parsed=python,embedded_workflow_python=py,shell_syntax_blocks=shell,pending_native_object_pins=8,new_model_predictions=0,new_native_compilations=0,new_native_gate_calls=0,new_subject_entries=0,new_guest_entries=0)
(R/'preflight.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(status=result['status'],files=len(files),python_files=len(python),workflow_python=len(py),shell_blocks=len(shell),pending_pins=8),sort_keys=True))
