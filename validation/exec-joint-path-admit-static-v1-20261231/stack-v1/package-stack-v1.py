#!/usr/bin/env python3
"""Seal all actual 24-object stack reports and complete data-control evidence."""
from pathlib import Path
import csv,hashlib,json,lzma,stat,tarfile
ROOT=Path('/tmp/HeptaKernel-joint-admit-static-532aafcf-v2')
DEST=ROOT/'capsule-stack-v1'
BLOCK=65536
def identity(path):
 h=hashlib.sha256();n=0
 with path.open('rb') as f:
  for data in iter(lambda:f.read(BLOCK),b''):h.update(data);n+=len(data)
 return {'bytes':n,'sha256':h.hexdigest(),'mode':stat.S_IMODE(path.lstat().st_mode)}
small=json.loads((ROOT/'stack-attempt-01/stack-65536/report.json').read_bytes())
large=json.loads((ROOT/'stack-attempt-01/stack-262144/report.json').read_bytes())
controls=json.loads((ROOT/'stack-controls-attempt-01/report.json').read_bytes())
assert small['status']=='MARGIN_INSUFFICIENT' and large['status']=='STATIC_STACK_PASS'
assert controls['status']=='PASS' and controls['cases_count']==19
for report in (small,large):
 assert report['maximum_invocation_bytes']==35360 and report['required_stack_bytes']==110176
 assert report['complete_input_readback'] and report['complete_native_instruction_coverage']
 assert report['independent_export_analyses']==32 and report['all_export_reachable_functions']==417
 assert report['subject_calls']==0 and not report['runtime_qualified'] and not report['default_runtime_adopted']
assert small['all_export_reachable_instructions']==large['all_export_reachable_instructions']==118409
assert len(large['synchronous_trap_sites'])==883
DEST.mkdir()
with (DEST/'public-export-bounds.csv').open('x',newline='') as f:
 writer=csv.writer(f);writer.writerow(['export','entry_bound_bytes','external_entry_return_bytes','maximum_invocation_bytes','required_stack_bytes','reachable_functions','reachable_instructions'])
 for name,row in sorted(large['public_export_bounds'].items()):
  writer.writerow([name,*[row[k] for k in ('entry_bound_bytes','external_entry_return_bytes','maximum_invocation_bytes','required_stack_bytes','reachable_functions','reachable_instructions')]])
(DEST/'entry-longest-paths.json').write_text(json.dumps({name:row['longest_path'] for name,row in large['entry_bounds'].items()},sort_keys=True,indent=2)+'\n')
paths=[]
for prefix in ('attempt-02','stack-attempt-01','stack-controls-attempt-01'):
 for path in sorted((ROOT/prefix).rglob('*')):
  assert not path.is_symlink()
  if path.is_file():paths.append(path)
  else:assert path.is_dir()
paths.extend(ROOT/p for p in ('source/tools/check_disk_init_exec_joint_path_admit_stack_v1.py',
 'source/tests/test_disk_init_exec_joint_path_admit_stack_v1.py','source/tools/check_disk_init_boot_stack.py',
 'source/compatibility/disk-init-boot-stack-abi.json','provenance/run-stack-attempt-01.py',
 'run-controls-attempt-01.py','controls-attempt-01.command.json','controls-attempt-01.stdout','controls-attempt-01.stderr'))
paths=sorted(set(paths),key=lambda p:p.relative_to(ROOT).as_posix())
members=[dict(path=p.relative_to(ROOT).as_posix(),kind='file',**identity(p)) for p in paths]
payload=sum(x['bytes'] for x in members)
assert payload<500000000
archive=DEST/'evidence.tar.xz'
with lzma.open(archive,'xb',format=lzma.FORMAT_XZ,preset=8) as xz:
 with tarfile.open(fileobj=xz,mode='w|',format=tarfile.PAX_FORMAT) as tar:
  for path,row in zip(paths,members,strict=True):
   item=tarfile.TarInfo(row['path']);item.size=row['bytes'];item.mode=row['mode'];item.uid=item.gid=item.mtime=0;item.uname=item.gname=''
   with path.open('rb') as f:tar.addfile(item,f)
for path,row in zip(paths,members,strict=True):
 assert identity(path)=={k:row[k] for k in ('bytes','sha256','mode')},row['path']
a=identity(archive)
manifest={'schema':'heptakernel.exec-joint-admit-static-stack-capsule.v1','scope':'Complete independent 24-object read-only stack proof, both capacities, all original build inputs and outputs, and every full copied/mutated input and original output of 19 data-only controls. No generated subject execution.','archive':dict(path=archive.name,bytes=a['bytes'],sha256=a['sha256']),'member_count':len(members),'members':members,'uncompressed_file_bytes':payload,'buffer_bound_bytes':BLOCK,'source_readback_complete':True,'new_subject_executions':0,'new_guest_executions':0,'prior_v1_attempt_01':'UNKNOWN_NOT_RESUMED'}
(DEST/'manifest.json').write_text(json.dumps(manifest,sort_keys=True,indent=2)+'\n')
parts=[]
with archive.open('rb') as f:
 offset=0;i=0
 while True:
  data=f.read(196605)
  if not data:break
  path=DEST/('evidence.tar.xz.part-'+str(i).zfill(3))
  with path.open('xb') as output:output.write(data)
  assert path.read_bytes()==data
  parts.append({'path':path.name,'offset':offset,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()})
  offset+=len(data);i+=1
assert offset==a['bytes']
index={'schema':'heptakernel.exec-joint-admit-static-stack-parts.v1','archive':manifest['archive'],'manifest':identity(DEST/'manifest.json'),'parts':parts}
(DEST/'parts.json').write_text(json.dumps(index,sort_keys=True,indent=2)+'\n')
summary={'schema':'heptakernel.exec-joint-admit-static-stack-summary.v1','status':'STATIC_STACK_PASS_AT_262144','candidate_results':{'65536':'MARGIN_INSUFFICIENT','262144':'STATIC_STACK_PASS'},'maximum_invocation_bytes':35360,'required_stack_bytes':110176,'margin_policy':{'minimum_capacity_multiple':3,'additional_reserve_bytes':4096},'public_exports':32,'native_functions':417,'decoded_instructions':118437,'native_instructions':118409,'padding_instructions':28,'synchronous_trap_sites':883,'unreachable_native_instructions':0,'all_export_direct_call_sites':2691,'linked_text_bytes':large['linked_text_bytes'],'linked_text_sha256':large['linked_text_sha256'],'entry_bounds':{name:{k:row[k] for k in ('entry_bound_bytes','external_entry_return_bytes','maximum_invocation_bytes','required_stack_bytes','reachable_functions','reachable_instructions')} for name,row in large['entry_bounds'].items()},'controls_count':19,'controls_status':'PASS','all_original_build_bytes_reread':True,'checker':large['checker_sources']['tools/check_disk_init_exec_joint_path_admit_stack_v1.py'],'subject_calls':0,'generated_library_loads':0,'guest_executions':0,'runtime_qualified':False,'default_runtime_adopted':False,'full_linux_acceptance':'HOLD','member_count':len(members),'uncompressed_file_bytes':payload,'archive':manifest['archive'],'parts':len(parts),'complete_restore_readback':'PENDING_SEPARATE_RUN','build_evidence_recovery':'daa8571e5ba70ca364e7f53d357fcb9f7952687c'}
(DEST/'summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:summary[k] for k in ('status','maximum_invocation_bytes','required_stack_bytes','controls_count','member_count','uncompressed_file_bytes','archive','parts')},sort_keys=True),flush=True)
