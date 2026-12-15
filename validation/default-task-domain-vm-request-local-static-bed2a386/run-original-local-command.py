import pathlib,json,hashlib,ast,re,subprocess,datetime,time,sys
BASE=pathlib.Path('/workspace/scratch/f5e805a347a4')
ROOT=pathlib.Path('/tmp/heptakernel-f5e805-request-fixed')
inputs=json.loads(pathlib.Path('/tmp/request-bed2-materialization-inputs.json').read_text())
def identity(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
old={r['path']:r for r in inputs['old_sources']};rows=[]
for row in inputs['fixed_sources']:
 p=ROOT/row['path'];prior=p.read_bytes();assert identity(prior)=={k:old[row['path']][k] for k in ('bytes','sha256','git_blob')}
 b=row['content'].encode();assert identity(b)=={k:row[k] for k in ('bytes','sha256','git_blob')};p.write_bytes(b);assert p.read_bytes()==b
 rows.append(dict(path=row['path'],before=identity(prior),after=identity(b)))
source=ROOT/'tests/default_task_domain_vm_request_build_support.py';ast.parse(source.read_text())
wf=ROOT/'.github/workflows/native-default-task-domain-vm-request-compile.yml';text=wf.read_text();n=0
for m in re.finditer(r"(?m)^          python3[^\n]*<<'([A-Za-z_][A-Za-z_0-9]*)'[^\n]*\n",text):
 stop=text.index('\n          '+m.group(1),m.end());body='\n'.join(line[10:] if line.startswith('          ') else line for line in text[m.end():stop].splitlines());ast.parse(body);n+=1
output=pathlib.Path('/tmp/heptakernel-request-bed2-local-command');output.mkdir(exist_ok=False)
(output/'materialization-overlay.json').write_text(json.dumps(dict(candidate='bed2a3866fc2cdb3492c8a151a2f79ae2524f94a',files=rows,syntax='AST_PASS',workflow_embedded_python=n,original_source_snapshot='58adc6f26117a5b1f7a38db13b25a2fc15bf3237',restored_source_count=198),indent=2,sort_keys=True)+'\n')
command=[sys.executable,'-I','-S','-B',str(source),'--output',str(ROOT/'build/default-task-domain-vm-request-second-local-native'),'--core-compiler',str(ROOT/'build/core-compiler/native-compiler'),'--disjoint-compiler-dir',str(ROOT/'build/link-disjoint-compiler'),'--views-compiler-dir',str(ROOT/'build/link-views-compiler')]
start=time.perf_counter();record=dict(command=command,cwd=str(ROOT),source_candidate='bed2a3866fc2cdb3492c8a151a2f79ae2524f94a',started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),status='RUNNING',new_producer_bootstraps=0,original_producer_archive='bed88c8669b9febed72872e59d2311e6e5ed2cdc')
(output/'command.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
try:
 with (output/'stdout.txt').open('xb') as out,(output/'stderr.txt').open('xb') as err:r=subprocess.run(command,cwd=ROOT,stdout=out,stderr=err,timeout=420)
 record.update(returncode=r.returncode,status='PASS' if r.returncode==0 else 'FAIL')
except BaseException as e:record.update(status='FAIL',error=repr(e));raise
finally:
 record.update(finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),elapsed_seconds=time.perf_counter()-start)
 for name in ('stdout','stderr'):
  p=output/(name+'.txt')
  if p.exists():record[name]=dict(path=str(p),**identity(p.read_bytes()))
 (output/'command.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n');print(json.dumps(record,sort_keys=True),flush=True)
 report=ROOT/'build/default-task-domain-vm-request-second-local-native/report.json'
 if report.exists():(output/'native-report.json').write_bytes(report.read_bytes())
 print((output/'stderr.txt').read_text()[-4000:],flush=True)
sys.exit(r.returncode)
