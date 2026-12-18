#!/usr/bin/env python3
import gc,hashlib,json,lzma,os,pathlib,resource,stat,subprocess,sys,time
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
BASE=pathlib.Path('/home/qq/heptakernel-hia-8fc1-20261218')
ROOT=BASE/'HeptaKernel-descriptor-start-qualified'
HERE=pathlib.Path(__file__).resolve().parent
EXPECTED_HERE=ROOT/'build/runtime95-qualifier-repair-b21d94a3'
assert HERE==EXPECTED_HERE
SOURCE_COMMIT='d420f7ae9447ef69dd580af6b6b69ca96d3f6b32'
SOURCE_TREE='dcf8a067118c95dd556921281337c8db63bc392f'
CHECKER_COMMIT='b21d94a3eaeec9e20b593fd56f4cd1ab9d78d585'
CHECKER_TREE='965baab5fec540a06bf13f96e7758f7001cac2b4'
CHECKER_SHA='6f26c1e032b36c66f95b9599111419de1852f9bf477ac03f426770fc7c5139ab'
CHECKER_BLOB='9c03cb746dee389d233b1bd14db4837a701b7483'
CHECKER=HERE/'source/tools/qualify_disk_init_descriptor_start.py'
DIAGNOSTIC=BASE/'setup/runtime95-role-and-aggregation-input-diagnostic-v2.json'
DIAGNOSTIC_SHA='3095a0c376556befb886ef5d2e7515b9e57e01974fb8c69db177f91946c29241'
ORIGINAL_TERMINAL=json.loads("{\"at_unix_ms\":1797594515843,\"audit_recorded\":true,\"automatic_retry\":false,\"cancelled\":false,\"exit_code\":1,\"job_id\":\"1a288c9d9b8-774e-5087\",\"launch_nonce\":\"8e8ecdeee3051cd4ee2a6db851d20e71\",\"log_bytes\":{\"stderr\":{\"seen\":550,\"stored\":550},\"stdout\":{\"seen\":1360,\"stored\":1360}},\"log_errors\":{\"stderr\":null,\"stdout\":null},\"log_synced\":{\"stderr\":true,\"stdout\":true},\"log_truncated\":{\"stderr\":false,\"stdout\":false},\"output_complete\":true,\"output_durable\":true,\"state\":\"failed\",\"terminal_publication_confirmed\":true,\"terminal_publication_protocol\":1,\"timed_out\":false}")
WRAPPER=json.loads("\"#!/usr/bin/env python3\\nimport hashlib,pathlib,runpy,sys\\nif sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')\\nHERE=pathlib.Path(__file__).resolve().parent\\nROOT=pathlib.Path('/home/qq/heptakernel-hia-8fc1-20261218/HeptaKernel-descriptor-start-qualified')\\nCHECKER=HERE/'source/tools/qualify_disk_init_descriptor_start.py'\\nassert hashlib.sha256(CHECKER.read_bytes()).hexdigest()=='6f26c1e032b36c66f95b9599111419de1852f9bf477ac03f426770fc7c5139ab'\\nnamespace=runpy.run_path(str(CHECKER),run_name='heptakernel_runtime95_independent_reaggregation')\\nmain=namespace['main']\\nassert main.__globals__['__file__']==str(CHECKER)\\nmain.__globals__['ROOT']=ROOT\\nmain.__globals__['SOURCE']=ROOT/'src/disk_init_descriptor_start.hepta'\\nmain.__globals__['WORKFLOW']=ROOT/'.github/workflows/native-disk-init-descriptor-start.yml'\\nassert main.__globals__['__file__']==str(CHECKER)\\nsys.argv=[str(CHECKER),'--runtime-report',str(ROOT/'build/descriptor-start-runtime/revisions/20261218T105420Z-7c1bde8283f3/build/report.json'),'--report-prefix',str(ROOT/'build/descriptor-start'),'--expected-counts',str(ROOT/'compatibility/disk-init-descriptor-start-ci-counts.json'),'--source-commit','d420f7ae9447ef69dd580af6b6b69ca96d3f6b32','--output',str(HERE/'qualification')]\\nmain()\\n\"")
def identity(path):
 p=pathlib.Path(path).resolve();before=p.stat();assert stat.S_ISREG(before.st_mode)
 h=hashlib.sha256()
 with p.open('rb') as f:
  for raw in iter(lambda:f.read(65536),b''):h.update(raw)
 after=p.stat();assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns)
 return dict(path=str(p),bytes=before.st_size,sha256=h.hexdigest())
def read_auth(receipt):
 p=pathlib.Path(receipt['path']);assert identity(p)==receipt
 with p.open() as f:value=json.load(f)
 assert identity(p)==receipt
 return value
def write_once(path,raw):
 path=pathlib.Path(path);path.parent.mkdir(parents=True,exist_ok=True)
 with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
def json_once(path,value):write_once(path,(json.dumps(value,sort_keys=True,indent=2)+'\n').encode())
def git(*args):return subprocess.check_output(['/usr/bin/git','-C',str(ROOT),*args])
def source_clean():
 assert git('rev-parse','HEAD').decode().strip()==SOURCE_COMMIT
 assert git('rev-parse','HEAD^{tree}').decode().strip()==SOURCE_TREE
 assert not git('diff','--name-only').strip() and not git('diff','--cached','--name-only').strip()
 assert not (ROOT/'build/descriptor-start-ci').exists()
def diagnostic():
 row=identity(DIAGNOSTIC);assert row['sha256']==DIAGNOSTIC_SHA
 value=read_auth(row);assert value['report_count']==21 and value['compiler_identity_count']==11 and value['profile_environment_count']==12
 assert value['original_workflow_status']=='FAIL' and value['new_native_executions']==value['new_guest_executions']==0
 return value
def make_inventory():
 source_clean();d=diagnostic();inputs={}
 def add(receipt,role):
  assert identity(receipt['path'])==receipt,role
  p=receipt['path']
  if p in inputs:
   assert inputs[p]['identity']==receipt
   inputs[p]['roles'].append(role)
  else:inputs[p]=dict(identity=receipt,roles=[role])
 add(identity(DIAGNOSTIC),'compiler-role-diagnostic')
 for key in ('runtime','checker','workflow','expected_counts','original_campaign','environment','released_bootstrap','irq_release_lock','irq_qualification_report'):add(d[key],key)
 for role,row in d['role_mapping'].items():add(row['identity'],'compiler:'+role)
 built=read_auth(d['runtime']);native=built['native']
 assert built['native_linked_object_count']==native['linked_object_count']==95 and len(built['native_call_binding'])==24
 for key in ('preserved_paging_activate_runtime_report','descriptor_start_report','paging_activate_report','activation_start_report','stop_start_report'):
  add(native[key],'native:'+key)
 for index,(path,expected) in enumerate(zip(native['object_paths'],native['object_sha256'],strict=True)):
  row=identity(path);assert row['sha256']==expected
  add(row,'native-object:'+str(index))
 for key in ('linked','image'):add(built['executable'][key],'executable:'+key)
 for relative,row in built['source_inputs'].items():
  assert not pathlib.Path(relative).is_absolute() and '..' not in pathlib.Path(relative).parts
  assert row['path']==str((ROOT/relative).resolve())
  add(row,'source:'+relative)
  captured=identity(pathlib.Path(built['output'])/'inputs'/relative)
  assert (captured['bytes'],captured['sha256'])==(row['bytes'],row['sha256'])
  add(captured,'captured-source:'+relative)
 source_count=len(built['source_inputs']);object_count=len(native['object_paths'])
 del built,native;gc.collect()
 for name,item in d['reports'].items():
  add(item['receipt'],'campaign:'+name);r=read_auth(item['receipt']);assert r['status']=='PASS'
  for field in ('proof','controls'):
   value=r.get(field)
   if isinstance(value,dict) and set(value)=={'path','bytes','sha256'}:add(value,'campaign:'+name+':'+field)
  del r;gc.collect()
 for path,sha in ((BASE/'logs/runtime95-binutils44-exact-workflow-aggregation.log','772c991308e13873589be609682f82bfca5913c0c2bdb042c582be02af1e8cc5'),(BASE/'logs/runtime95-binutils44-sequential-build-and-campaigns.log','765ed7c9c6d79716178a3bd0af984037ec1637a2a20fc1dcb1303b3ec5691870')):
  row=identity(path);assert row['sha256']==sha;add(row,'original-workflow-log')
 manifest=dict(schema='heptakernel.runtime95-independent-aggregation-inputs.v1',source_commit=SOURCE_COMMIT,checker_commit=CHECKER_COMMIT,original_workflow_status='FAIL',runtime=d['runtime'],reports={k:v['receipt'] for k,v in d['reports'].items()},source_input_count=source_count,native_objects_reread=object_count,input_count=len(inputs),inputs=[inputs[k] for k in sorted(inputs)],new_native_executions=0,new_guest_executions=0,peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
 source_clean();json_once(HERE/'input-manifest.json',manifest)
 print(json.dumps(dict(manifest=identity(HERE/'input-manifest.json'),input_count=len(inputs),sources=source_count,objects=object_count,peak_rss_kib=manifest['peak_rss_kib']),sort_keys=True),flush=True)
def package():
 d=diagnostic();p=HERE/'qualification/report.json';qid=identity(p);ci=read_auth(qid)
 assert ci['status']=='PASS' and ci['source_commit']==SOURCE_COMMIT
 assert ci['checker']==identity(CHECKER) and ci['workflow']==d['workflow'] and ci['runtime']==d['runtime']
 assert ci['expected_counts']==d['expected_counts']
 assert ci['native_objects']==95 and ci['assembly_call_sites']==24 and ci['campaign_count']==len(ci['reports'])==21 and ci['actual_guest_boots']==42
 assert ci['descriptor_start_runtime_qualified'] is True and ci['complete_runtime_matrix_qualified'] is False and ci['full_hia_rewrite_complete'] is False and ci['full_linux_acceptance']=='HOLD'
 assert {k:v['receipt'] for k,v in ci['reports'].items()}=={k:v['receipt'] for k,v in d['reports'].items()}
 assert all(row['report']['status']=='PASS' for row in ci['reports'].values())
 inventory=ci['compiler_profile_inventory'];assert inventory['top_level_compiler_identity_count']==11 and inventory['compiler_profile_count']==12
 assert inventory['compiler_identities']=={**d['compiler_identities'],'irq':d['timer_compilers']['irq']}
 summary=dict(schema='heptakernel.runtime95-independent-reaggregation-package.v1',qualification=qid,source_commit=SOURCE_COMMIT,checker_commit=CHECKER_COMMIT,checker=identity(CHECKER),original_workflow_status='FAIL',qualified_by='independent corrected checker over unchanged original d420 execution evidence',campaigns=21,native_objects=95,actual_original_guest_boots=42,new_native_executions=0,new_guest_executions=0,full_linux_acceptance='HOLD')
 del ci,inventory;gc.collect()
 compressed=HERE/'qualification-report.json.xz';assert not compressed.exists()
 with p.open('rb') as src,lzma.open(compressed,'xb',preset=3) as dest:
  for block in iter(lambda:src.read(65536),b''):dest.write(block)
 h=hashlib.sha256();size=0
 with lzma.open(compressed,'rb') as f:
  for block in iter(lambda:f.read(65536),b''):h.update(block);size+=len(block)
 assert size==qid['bytes'] and h.hexdigest()==qid['sha256'] and identity(p)==qid
 summary['compressed_qualification']=identity(compressed);summary['compressed_roundtrip_verified']=True;summary['peak_rss_kib']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
 json_once(HERE/'package-receipt.json',summary);print(json.dumps(summary,sort_keys=True),flush=True)
def main():
 source_clean();assert not (HERE/'transaction.json').exists()
 d=diagnostic()
 state=dict(schema='heptakernel.runtime95-independent-reaggregation-transaction.v1',status='PREPARING',operation_key='heptakernel-8fc1-20261218-runtime95-d420-b21-independent-reaggregation-v1',source_commit=SOURCE_COMMIT,source_tree=SOURCE_TREE,checker_commit=CHECKER_COMMIT,checker_tree=CHECKER_TREE,original_job_id='1a288c9d9b8-774e-5087',original_process_terminal=ORIGINAL_TERMINAL,original_workflow_status='FAIL',source_and_original_artifacts_modified=False,new_native_executions=0,new_guest_executions=0,new_guest_or_native_credit=False,full_runtime_rebuilds=0,full_linux_acceptance='HOLD',checker_globals_rebound=['ROOT','SOURCE','WORKFLOW'],checker_file_identity_preserved=True,stages=[],runner=identity(__file__),started_unix=time.time())
 def save():
  tmp=HERE/'transaction.json.tmp'
  with tmp.open('w') as f:json.dump(state,f,sort_keys=True,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
  os.replace(tmp,HERE/'transaction.json')
 def run(name,argv):
  logfile=HERE/(name+'.log');row=dict(name=name,argv=argv,started_unix=time.time());state['stages'].append(row);save()
  with logfile.open('xb') as log:r=subprocess.run(argv,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=600)
  row.update(exit_code=r.returncode,completed_unix=time.time(),log=identity(logfile));save()
  assert r.returncode==0,(name,r.returncode)
 try:
  cgline=next(line for line in pathlib.Path('/proc/self/cgroup').read_text().splitlines() if line.startswith('0::'));cg=pathlib.Path('/sys/fs/cgroup')/cgline.split('::',1)[1].lstrip('/')
  limits=dict(memory_max=(cg/'memory.max').read_text().strip(),cpu_max=(cg/'cpu.max').read_text().strip(),nice=os.getpriority(os.PRIO_PROCESS,0))
  quota,period=limits['cpu_max'].split();assert limits['memory_max']=='536870912' and quota!='max' and int(quota)==int(period) and limits['nice']==10
  state['limits']=limits;save()
  assert ORIGINAL_TERMINAL['state']=='failed' and ORIGINAL_TERMINAL['exit_code']==1 and ORIGINAL_TERMINAL['job_id']==state['original_job_id'] and ORIGINAL_TERMINAL['terminal_publication_confirmed'] is True and ORIGINAL_TERMINAL['output_durable'] is True
  assert git('rev-parse',CHECKER_COMMIT+'^{tree}').decode().strip()==CHECKER_TREE
  checker_raw=git('show',CHECKER_COMMIT+':tools/qualify_disk_init_descriptor_start.py')
  assert len(checker_raw)==24348 and hashlib.sha256(checker_raw).hexdigest()==CHECKER_SHA and hashlib.sha1(b'blob '+str(len(checker_raw)).encode()+b'\0'+checker_raw).hexdigest()==CHECKER_BLOB
  write_once(CHECKER,checker_raw);write_once(HERE/'execute-qualifier.py',WRAPPER.encode())
  write_once(HERE/'checker-correction.patch',git('diff',SOURCE_COMMIT,CHECKER_COMMIT,'--','tools/qualify_disk_init_descriptor_start.py'))
  write_once(HERE/'checker-commit.txt',git('cat-file','commit',CHECKER_COMMIT))
  json_once(HERE/'original-process-terminal.json',ORIGINAL_TERMINAL)
  for key in ('original_campaign','checker','workflow','expected_counts'):
   row=d[key];assert identity(row['path'])==row;write_once(HERE/'original-evidence'/(key+'-'+pathlib.Path(row['path']).name),pathlib.Path(row['path']).read_bytes())
  original=read_auth(d['original_campaign']);assert original['status']=='FAIL'
  assert original['steps'][-1]['exit_code']==1 and all(row['exit_code']==0 for row in original['steps'][:3])
  state['original_campaign']=d['original_campaign'];state['compiler_diagnostic']=identity(DIAGNOSTIC)
  state['checker']=identity(CHECKER);state['wrapper']=identity(HERE/'execute-qualifier.py')
  state['environment_controls']={k:os.environ[k] for k in ('PYTHONMALLOC','MALLOC_ARENA_MAX','PYTHONDONTWRITEBYTECODE')}
  state['status']='RUNNING';save()
  run('input-inventory',['/usr/bin/python3','-B',str(pathlib.Path(__file__).resolve()),'--inventory'])
  manifest_id=identity(HERE/'input-manifest.json');manifest=read_auth(manifest_id);state['input_manifest']=manifest_id;save()
  for row in manifest['inputs']:assert identity(row['identity']['path'])==row['identity']
  run('corrected-qualifier',['/usr/bin/python3','-B',str(HERE/'execute-qualifier.py')])
  run('package',['/usr/bin/python3','-B',str(pathlib.Path(__file__).resolve()),'--package'])
  for row in manifest['inputs']:assert identity(row['identity']['path'])==row['identity']
  assert identity(CHECKER)==state['checker'] and identity(HERE/'execute-qualifier.py')==state['wrapper'] and identity(__file__)==state['runner']
  source_clean();packed=read_auth(identity(HERE/'package-receipt.json'))
  state.update(status='PASS',qualification_status='PASS_BY_INDEPENDENT_CORRECTED_CHECKER',qualification=packed['qualification'],compressed_qualification=packed['compressed_qualification'],package_receipt=identity(HERE/'package-receipt.json'),all_original_inputs_stable=True,unchanged_original_reports=21,actual_original_guest_boots=42,completed_unix=time.time(),peak_child_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
  save();print(json.dumps(dict(status=state['status'],qualification_status=state['qualification_status'],original_workflow_status='FAIL',new_native_executions=0,new_guest_executions=0,transaction=identity(HERE/'transaction.json'),qualification=state['qualification'],compressed_qualification=state['compressed_qualification'],peak_child_rss_kib=state['peak_child_rss_kib']),sort_keys=True),flush=True)
 except BaseException as error:
  state.update(status='FAIL',error=repr(error),completed_unix=time.time());save();raise
if sys.argv[1:]==['--inventory']:make_inventory()
elif sys.argv[1:]==['--package']:package()
else:
 assert not sys.argv[1:]
 main()
