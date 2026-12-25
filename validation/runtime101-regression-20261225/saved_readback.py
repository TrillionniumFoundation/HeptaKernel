from pathlib import Path
import json,re,shutil,subprocess,sys,time,traceback
sys.dont_write_bytecode=True
task=Path('/home/qq/heptakernel-hia-native-20261225-runtime-discovery-r1')
repo=task/'HeptaKernel'
sys.path[:0]=[str(repo/'tools'),str(repo/'tests')]
import disk_init_runtime_support as support
import test_disk_init_process as process
import test_disk_init_timer as timer
output=task/'saved-readback-r2';output.mkdir(exist_ok=False)
baseline=task/'runtime101-build-r2/report.json'
report=dict(schema='heptakernel.runtime101.saved-readback.v1',status='RUNNING',
 source_head='832fb7d4a27029f30f4ddcec1d2b8f6f3462ca27',source_root=str(repo),output=str(output),
 started_unix=time.time(),new_qemu_boots=0,new_native_compilations=0,full_linux_acceptance='HOLD',
 baseline_report=support.identity(baseline),groups=[])
def normalized(value):return json.loads(json.dumps(value))
def save():support.write_json(output/'report.json',report)
def say(row):print(json.dumps(row,sort_keys=True),flush=True)
def git_state():
 head=subprocess.run(['/usr/bin/git','rev-parse','HEAD'],cwd=repo,check=True,capture_output=True,text=True).stdout.strip()
 dirty=subprocess.run(['/usr/bin/git','status','--porcelain','--untracked-files=no'],cwd=repo,check=True,capture_output=True,text=True).stdout
 assert head==report['source_head'] and dirty=='',(head,dirty)
def static(group,rec):
 assert rec['status']=='PASS'
 assert support.identity(baseline)==rec['runtime_report']==report['baseline_report']
 assert rec['runtime_image']==built['executable']['image']
 for name,row in rec['source_inputs'].items():
  assert support.identity(repo/name)==row,name
  assert support.sha((group/'inputs'/name).read_bytes())==row['sha256'],name
 for name,row in rec['tools'].items():assert support.identity(row['path'])==row,name
 ident=rec['artifact_manifest'];path=Path(ident['path'])
 assert support.sha(path.read_bytes())==ident['sha256']
 rows=json.loads(path.read_bytes());assert len(rows)==ident['files'];total=0
 for name,row in rows.items():
  relative=Path(name);assert not relative.is_absolute() and '..' not in relative.parts
  item=group/relative;assert not item.is_symlink()
  content=item.read_bytes();assert row==dict(bytes=len(content),sha256=support.sha(content)),str(item)
  total+=len(content)
 return dict(identity=support.identity(path),files=len(rows),bytes=total)
def scratch(group,name,src):
 dest=output/group/name;dest.mkdir(parents=True,exist_ok=False)
 shutil.copyfile(src/'debug.log',dest/'debug.log');return dest
save()
try:
 git_state();say(dict(stage='runtime101-static-readback',status='RUNNING'))
 built=support.runtime.verify_runtime(baseline)
 assert built['native_linked_object_count']==101 and built['status']=='BUILT'
 report.update(runtime_image=built['executable']['image'],native_linked_object_count=101,baseline_manifest=built['artifact_manifest'])
 say(dict(stage='runtime101-static-readback',status='PASS',objects=101))
 for label,dirname,kind,count in (('runtime12','guest-runtime12-r2','runtime',12),('readonly12','guest-readonly12-r2','runtime',12),('process6','guest-process6-r2','process',6),('timer4','guest-timer4-r2','timer',4)):
  group=task/dirname;path=group/'report.json';identity=support.identity(path);rec=json.loads(path.read_bytes())
  assert len(rec['results'])==rec['boots']==count
  before=static(group,rec)
  row=dict(name=label,status='RUNNING',report=identity,manifest=before,source_inputs=len(rec['source_inputs']),tools=len(rec['tools']),cases=[])
  report['groups'].append(row);save()
  for case in rec['results']:
   assert case['status']=='PASS'
   fixture=case['fixture']
   if kind=='runtime':
    name=case['case']['name'];src=group/name;dest=scratch(label,name,src)
    observed=support.observe(dest,built,fixture,case['machine'],case['case']['kind'],Path(case['module']['path']) if case['module'] else None)
    assert normalized(observed)==case['observations'],name
    assert case['disk_before_sha256']==case['disk_after_sha256']==support.sha(Path(fixture['image']).read_bytes())
   elif kind=='process':
    name=case['name'];src=group/name;dest=scratch(label,name,src)
    assert normalized(process.observe(dest,built,fixture,case['machine']))==case['observations'],name
   else:
    name=case['board']+'-'+case['variant'];src=group/name
    raw=(src/'hardware.log').read_text();all_events=timer.hardware_events(raw)
    events=[event for event in all_events if event['vector']==32]
    assert len(re.findall(r'^Servicing hardware INT=0x20$',raw,re.M))==len(events)
    headers=re.findall(r'^\s*\d+: v=20 e=([0-9a-f]+) i=(\d+) cpl=(\d+)',raw,re.M)
    assert len(headers)==len(events) and all(e=='0000' and i=='0' and c=='3' for e,i,c in headers)
    assert all(event['vector']==32 for event in all_events if event['cpl']==3)
    machine=case['machine'];user=fixture['program']
    assert len(events)==machine['snapshots'][-1]['ticks']==case['actual_cpl3_irqs']
    work=[e for e in events if not(user['symbols']['user_pause']<=e['rip']<user['symbols']['user_pause_end'])]
    assert len(work)==case['workload_irq_events'] and len(work)>=2
    wanted=support.expected_calls(fixture);observations=[]
    assert len(machine['snapshots'])==2
    for i,snapshot in enumerate(machine['snapshots']):
     leaf='snapshot-'+str(i);dest=scratch(label,name+'/'+leaf,src/leaf)
     observations.append(dict(runtime=support.observe(dest,built,fixture,snapshot,'positive'),timer=timer.check_timer(snapshot,built,fixture,events,wanted)))
    assert normalized(observations)==case['observations'],name
    first,second=machine['snapshots'];assert second['ticks']>=first['ticks']+8
    assert second['ticks']-first['ticks']==case['additional_idle_irqs']
    symbols=built['physical_binding']['symbols'];_,at0,get0=timer.kernel_memory(first,symbols);_,at1,get1=timer.kernel_memory(second,symbols)
    for field,size in (('runtime_state',256),('frame_bridge_context',13712),('user_first',8192),('pmm_work',12288),('pmm_metadata',4096),('user_memory_work',12288),('user_memory_claim_state',16),('loader_alias_retire_state',16),('loader_alias_retire_receipt',64),('paging_request',320),('paging_receipt',32),('gs_descriptor',32),('process_state',32)):
     support.compare(get1(field,size),get0(field,size),'Saved resumed timer preserves '+field)
    for frame in support.USER_FRAME_NAMES:
     field='allocated-user-'+frame
     support.compare(Path(second['dumps'][field]['file']['path']).read_bytes(),Path(first['dumps'][field]['file']['path']).read_bytes(),'Saved additional IRQ preserves '+frame)
    support.compare(at1(symbols['syscall_top']-160,160),at0(symbols['syscall_top']-160,160),'Saved syscall frame')
    assert normalized(timer.corruption_controls(second,built,fixture,events,wanted))==case['observer_controls']
   assert support.sha(Path(fixture['image']).read_bytes())==fixture['image_sha256']
   assert json.loads((src/'report.json').read_bytes())==case,name
   row['cases'].append(dict(name=name,status='PASS',case_report=support.identity(src/'report.json')))
  assert static(group,rec)==before and support.identity(path)==identity
  row.update(status='PASS',saved_cases=count,original_boots=rec['boots'],original_actual_syscalls=rec['actual_syscalls'],original_completed_returns=rec['completed_returns'])
  for key in ('actual_cpl3_irqs','additional_idle_irqs','observer_controls'):
   if key in rec:row[key]=rec[key]
  say(dict(stage=label+'-saved-readback',status='PASS',cases=count));save()
 git_state()
 assert support.identity(baseline)==report['baseline_report']
 assert support.identity(built['executable']['image']['path'])==built['executable']['image']
 report.update(status='PASS',saved_cases=sum(g['saved_cases'] for g in report['groups']),original_boots=sum(g['original_boots'] for g in report['groups']),original_actual_syscalls=sum(g['original_actual_syscalls'] for g in report['groups']),original_completed_returns=sum(g['original_completed_returns'] for g in report['groups']),source_and_tool_identities_reread=True,all_guest_artifacts_hashed_before_and_after=True,all_observation_results_recomputed_and_equal=True,baseline_build_and_original_guest_evidence_unmodified=True)
 say({k:report[k] for k in ('status','saved_cases','new_qemu_boots','original_boots','original_actual_syscalls','original_completed_returns')})
except BaseException as error:
 report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());traceback.print_exc();raise
finally:
 report['finished_unix']=time.time();save()
