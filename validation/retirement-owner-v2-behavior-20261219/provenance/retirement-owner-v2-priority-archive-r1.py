import hashlib,io,json,lzma,os,subprocess,tarfile,traceback
from pathlib import Path
root=Path('/home/qq/heptakernel-retirement-owner-v2-r1-951e7f116f9f')
candidate='b9ba901bedd10af6bb16a160f890a91eb9500f7b'
original=root/'build/retirement-owner-v2-ai395-r1-20261219'
replay=root/'build/retirement-owner-v2-replay-ai395-r2-20261219'
output=root/'build/retirement-owner-v2-priority-archive-r1-20261219'
jobs=Path('/home/qq/.local/state/hepta-runtime-mac-worker/jobs')
assert not output.exists()
output.mkdir(mode=0o700)
os.chdir(root)
def identity(path):
 path=Path(path);assert path.is_file() and not path.is_symlink(),str(path)
 before=path.stat();digest,size=hashlib.sha256(),0
 with path.open('rb') as stream:
  for block in iter(lambda:stream.read(1048576),b''):digest.update(block);size+=len(block)
 after=path.stat()
 assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
 assert size==before.st_size
 return dict(path=str(path),bytes=size,sha256=digest.hexdigest())
def write(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')
try:
 assert subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==candidate
 assert subprocess.check_output(['git','status','--porcelain','--untracked-files=no'])==b''
 built=json.loads((original/'native/report.json').read_bytes())
 host=json.loads((original/'host/report.json').read_bytes())
 result=json.loads((replay/'summary.json').read_bytes())
 assert result['status']=='PASS' and result['candidate']==candidate
 assert result['original_job_state']=='failed' and result['original_failure_preserved'] is True
 assert result['original_ordinary_host_calls']==result['independent_saved_replay_complete_calls']==18849
 assert result['additional_subject_calls']==result['compiler_executions']==result['guest_executions']==0
 assert result['required_stack_bytes']==63808 and result['fixed_stack_bytes']==65536
 assert result['unchanged_source_paths']==246 and result['original_evidence_unchanged'] is True
 assert host['status']=='PASS' and host['actual_subject_calls']==host['attempted_subject_calls']==18849
 assert built['status']=='COMPILED' and built['total_subject_object_compiles']==44
 assert built['original_native_gate_calls_with_subject_inputs']==8 and built['stack']['complete_export_count']==14
 for name,key in [('native/report.json','native_report'),('host/report.json','host_report'),('prepared/report.json','prepared_report'),('source-closure.json','source_closure')]:
  assert identity(original/name)==result[key]
 assert (original/'host.stdout').read_bytes()==(replay/'saved-replay.stdout').read_bytes()
 members={}
 def add(name,path):
  assert name not in members and not name.startswith('/') and '..' not in Path(name).parts
  members[name]=Path(path)
 for name in ['checkout.json','source-custody.json','source-closure.json','producer-validation.json','driver-failure.json','native/report.json','prepared/report.json','host/report.json','host/progress.json']:
  add('original-r1/'+name,original/name)
 for label in ['prepare','strict-native','saved-native-verification','host','saved-replay']:
  for suffix in ['-command.json','.stdout','.stderr']:add('original-r1/'+label+suffix,original/(label+suffix))
 for name in ['environment.json','original-identities-before.json','original-identities-after.json','saved-replay-command.json','saved-replay.stdout','saved-replay.stderr','summary.json']:
  add('independent-replay-r2/'+name,replay/name)
 for role in ['caller','workspace_mapping','workspace_ram','initial_paging','domain_owner','e820','reservation']:
  path=Path(built[role]['path']);assert identity(path)['sha256']==built[role]['object_sha256']
  add('native-final-objects/'+role+'.o',path)
 library=built['shared_library'];assert identity(library['path'])==library
 add('native-final-objects/complete-subject.so',library['path'])
 add('drivers/independent-replay-r2.py',root/'build/retirement-owner-v2-ai395-replay-r2-driver.py')
 terminals={}
 for label,job,code in [('original-r1-edquot','1a291771157-774e-ad48',1),('independent-replay-r2','1a291a871ec-774e-b0cb',0)]:
  directory=jobs/job;ep,wp=directory/'exit.json',directory/'exit.witness.json'
  terminal,witness=json.loads(ep.read_bytes()),json.loads(wp.read_bytes())
  assert terminal['job_id']==witness['job_id']==job and terminal['launch_nonce']==witness['launch_nonce']
  assert terminal['exit_code']==code and terminal['timed_out'] is terminal['cancelled'] is False
  assert terminal['output_complete'] is terminal['output_durable'] is True
  assert identity(ep)['sha256']==witness['exit_sha256']
  terminals[label]=dict(job_id=job,terminal=identity(ep),witness=identity(wp))
  for path in sorted(directory.iterdir()):
   if path.is_file() and not path.is_symlink() and (path.suffix=='.json' or path.name in ['stdout','stderr','stdout.log','stderr.log']):
    add('job-records/'+label+'/'+path.name,path)
 closure=json.loads((original/'source-closure.json').read_bytes())
 assert len(closure['source_paths'])==246 and closure['candidate']==candidate
 for name,pin in closure['source_paths'].items():
  raw=(root/name).read_bytes()
  assert dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())==pin
  assert subprocess.check_output(['git','show',candidate+':'+name])==raw
 journals={}
 for name,pin in host['output_files'].items():
  if '.jsonl' in name:
   actual=identity(original/'host'/name);assert actual==pin;journals[name]=actual
 assert journals
 manifest=dict(schema='heptakernel.retirement-owner-v2-priority-archive.v1',status='PRESERVED',candidate=candidate,
  ordinary_host_calls=18849,independent_saved_replay_complete_calls=18849,additional_subject_calls=0,compiler_executions=0,guest_executions=0,
  full_linux_acceptance='HOLD',terminal_inventory=terminals,all_246_sources_reread_and_match_candidate=True,
  complete_selected_raw_reports_and_final_objects=True,full_original_journals_included=False,
  original_journals_retained_remotely=journals,source_snapshot_copies_included=False,
  original_source_snapshots_retained_remotely=True,original_failed_job_preserved=True,
  files={name:identity(path) for name,path in sorted(members.items())})
 mp=output/'manifest.json';write(mp,manifest)
 archive=output/'retirement-owner-v2-priority.tar.xz'
 with archive.open('xb') as disk,lzma.LZMAFile(disk,'w',preset=6) as compressed,tarfile.open(fileobj=compressed,mode='w|') as tar:
  for name,path in [('manifest.json',mp),*sorted(members.items())]:
   before=identity(path)
   if name!='manifest.json':assert before==manifest['files'][name]
   info=tarfile.TarInfo(name);info.size=before['bytes'];info.mode=0o644;info.mtime=0
   with path.open('rb') as stream:tar.addfile(info,stream)
   assert identity(path)==before
 seen=set()
 with tarfile.open(archive,'r:xz') as tar:
  for member in tar:
   assert member.isfile() and member.name not in seen;seen.add(member.name)
   stream=tar.extractfile(member);digest,size=hashlib.sha256(),0
   for raw in iter(lambda:stream.read(1048576),b''):digest.update(raw);size+=len(raw)
   wanted=identity(mp) if member.name=='manifest.json' else manifest['files'][member.name]
   assert (size,digest.hexdigest())==(wanted['bytes'],wanted['sha256'])
 assert seen==set(members)|{'manifest.json'}
 assert subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==candidate
 assert subprocess.check_output(['git','status','--porcelain','--untracked-files=no'])==b''
 summary=dict(schema='heptakernel.retirement-owner-v2-priority-archive-result.v1',status='PRESERVED',candidate=candidate,
  archive=identity(archive),manifest=identity(mp),selected_complete_files=len(members),verified_tar_members=len(seen),
  selected_raw_bytes=sum(row['bytes'] for row in manifest['files'].values()),original_journal_files=len(journals),
  original_journal_bytes=sum(row['bytes'] for row in journals.values()),original_journals_retained_remotely=True,
  original_failed_job_preserved=True,ordinary_host_calls=18849,independent_saved_replay_complete_calls=18849,
  additional_subject_calls=0,compiler_executions=0,guest_executions=0)
 write(output/'summary.json',summary);print(json.dumps(summary,sort_keys=True),flush=True)
except BaseException as error:
 write(output/'archive-failure.json',dict(status='FAIL',error=repr(error),traceback=traceback.format_exc(),candidate=candidate,additional_subject_calls=0,compiler_executions=0))
 raise
