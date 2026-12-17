#!/usr/bin/env python3
"""Retain original 97-object boot, guest, and boundary evidence with exact bytes."""
import base64,hashlib,json,shutil,subprocess,sys,tarfile
from pathlib import Path
BASE=Path('/home/qian-qi/heptakernel-284970-build')
ROOT=BASE/'work97';OUT=BASE/'observe97-root-evidence'
CODE=json.load(sys.stdin);REPO='repos/TrillionniumFoundation/HeptaKernel/git/blobs'
def digest(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def ident(p):
 b=p.read_bytes();return dict(bytes=len(b),sha256=digest(b),git_blob_sha1=blob(b))
def github_blob(p):
 b=p.read_bytes();body=json.dumps(dict(encoding='base64',content=base64.b64encode(b).decode())).encode()
 reply=json.loads(subprocess.run([shutil.which('gh'),'api','--method','POST',REPO,'--input','-'],input=body,capture_output=True,check=True,timeout=120).stdout)
 assert reply['sha']==blob(b)
 back=json.loads(subprocess.run([shutil.which('gh'),'api',REPO+'/'+reply['sha']],capture_output=True,check=True,timeout=120).stdout)
 assert back['sha']==reply['sha'] and base64.b64decode(back['content'])==b
 return dict(path=str(p),blob_sha=reply['sha'],**ident(p),remote_byte_readback=True)
def main():
 OUT.mkdir(parents=True,exist_ok=False)
 files={}
 def add(name,path):
  assert not path.is_symlink() and path.is_file(),str(path)
  assert name not in files or files[name]==path,(name,str(path))
  files[name]=path
 report=dict(schema='heptakernel.observe97-root-evidence-retention.v1',status='FAIL',
    full_source_native_build_executed=False,full_runtime_qualified=False,full_linux_acceptance='HOLD')
 try:
  relink=json.loads((BASE/'observe97-boot-unit-01/report.json').read_bytes())
  guest=json.loads((BASE/'observe97-production-guests-03/report.json').read_bytes())
  legacy=json.loads((BASE/'observe97-legacy-controls-04/report.json').read_bytes())
  assert relink['status']==guest['status']==legacy['status']=='PASS'
  assert len(relink['native_call_binding'])==36
  assert guest['guest_executions']==6 and guest['actual_alias_refusal_guests']==4 and guest['actual_positive_guests']==2
  assert legacy['rejected_controls']==153 and not legacy['complete_legacy_gates_executed']
  for name,value in (('relink',relink),('guest',guest),('legacy',legacy)):
   assert not value['full_source_native_build_executed'] and not value['full_runtime_qualified'],name
  assert len(CODE)==len({row['path'] for row in CODE})==37
  for row in CODE:
   path=ROOT/row['path'];assert blob(path.read_bytes())==row['sha'],row['path']
   add('candidate-source/'+row['path'],path)
  for relative in ('tools/check_disk_init_boot_stack.py','tools/check_disk_init_fault_stack.py',
   'tools/check_disk_init_syscall_exit_stack.py','tools/bootcall_contract.py','tools/hia_object_snapshot.py',
   'arch/x86_64/disk_init_boot.ld','tests/disk_init_runtime_support.py','tests/virtio_blk_legacy_support.py'):
   add('candidate-source/'+relative,ROOT/relative)
  sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
  import build_disk_init_runtime as runtime
  revision=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT).decode().strip()
  assert revision=='06faba1536931a09024b06f12fd4e36473278cce'
  tree=subprocess.check_output(['git','ls-tree','-r','-z','HEAD'],cwd=ROOT)
  expected={}
  for row in tree.split(b'\0'):
   if row:
    meta,path=row.split(b'\t',1);expected[path.decode()]=meta.split()[2].decode()
  expected.update({row['path']:row['sha'] for row in CODE})
  source_files=[]
  for path in runtime.source_paths():
   relative=str(path.relative_to(ROOT));record=ident(path)
   assert record['git_blob_sha1']==expected[relative],relative
   source_files.append(dict(path=relative,**record))
  freeze=dict(schema='heptakernel.observe97-full-checkout-source-freeze.v1',status='PASS',
   base_commit=revision,code_files=CODE,source_count=len(source_files),source_files=source_files,
   all_sources_equal_base_git_blobs_or_declared_candidate_blobs=True,
   full_source_native_build_executed=False,full_runtime_qualified=False)
  fp=OUT/'source-freeze.json';fp.write_text(json.dumps(freeze,indent=2,sort_keys=True)+'\n');add('source-freeze.json',fp)
  observed_directories=[]
  for stem in ('observe97-root-install-01','observe97-boot-unit-01','observe97-production-guests-01',
   'observe97-production-guests-02','observe97-production-guests-03','observe97-legacy-controls-01',
   'observe97-legacy-controls-02','observe97-legacy-controls-03','observe97-legacy-controls-04'):
   directory=BASE/stem;observed_directories.append(dict(path=str(directory),exists=directory.exists()))
   if directory.exists():
    for path in directory.rglob('*'):
     if path.is_file():add(stem+'/'+str(path.relative_to(directory)),path)
  for name in ('observe97-boot-relink.py','observe97-production-guests.py',
   'observe97-production-guests-v2.py','observe97-production-guests-v3.py',
   'observe97-legacy-controls-postfence.py','observe97-legacy-controls-v2-fenced.py'):
   add('drivers/'+name,BASE/name)
  add('drivers/'+Path(__file__).name,Path(__file__).resolve())
  inventory=BASE/'runtime-audit97/inputs/structural-built97.json'
  add('structural-native-inventory.json',inventory)
  native=json.loads(inventory.read_bytes())
  assert len(native['object_paths'])==len(native['object_sha256'])==97
  for index,(name,digest_) in enumerate(zip(native['object_paths'],native['object_sha256'],strict=True)):
   path=Path(name);assert digest(path.read_bytes())==digest_
   add('raw-native-objects/'+str(index).zfill(3)+'.o',path)
  summary=dict(schema='heptakernel.observe97-root-validation-summary.v1',status='PASS',
   base_commit=revision,candidate_code_files=len(CODE),source_count=len(source_files),
   actual_native_objects=97,actual_assembly_calls=36,unique_assembly_exports=27,
   ordinary_observer_call_sites=7,boot_progress_call_sites=4,
   bootcall_metadata_bytes=relink['bootcall_metadata_inventory']['metadata_bytes'],
   stack_proofs={name:{key:relink[name][key] for key in ('native_regions','maximum_stack_bytes','required_stack_bytes','configured_stack_bytes')}
      for name in ('boot_stack_proof','fault_stack_proof','syscall_exit_stack_proof')},
   final_original_production_guest_executions=6,final_alias_refusal_guests=4,final_positive_guests=2,
   original_guest_observer_oracles_unchanged=True,changed_legacy_control_functions=153,
   complete_legacy_gates_executed=False,full_source_native_build_executed=False,
   full_runtime_qualified=False,full_linux_acceptance='HOLD',directories_observed=observed_directories,
   earlier_attempts=[
    dict(path='observe97-production-guests-01',status='FAIL',guest_executions=0,
     reason='The replay caller shifts every native object by 96 bytes. v1 incorrectly compared absolute code addresses to the standard image; v2 binds each original object and the exact uniform relocation.'),
    dict(path='observe97-production-guests-02',status='FAIL',guest_executions=6,all_six_behavior_results='PASS',
     reason='All 206 preexisting source identities remained unchanged, but observer functions lazily imported additional modules. v3 freezes their transitive static import closure before six complete reruns and passes final readback.'),
    dict(path='observe97-legacy-controls-02',status='FAIL',controls_executed=0,
     reason='The standalone driver tried to JSON-serialize a bytes-valued replacement. The final driver records explicit replacement_hex while executing the original bytes-valued control unmodified.')],
   uncertain_launches='Two unavailable legacy-driver launches were fenced using their exact identities. Historical outcomes remain unknown; the final successfully observed job uses a separately created immutable driver and output.')
  sp=OUT/'summary.json';sp.write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');add('summary.json',sp)
  for row in CODE:assert blob((ROOT/row['path']).read_bytes())==row['sha']
  for row in source_files:assert ident(ROOT/row['path'])=={key:row[key] for key in ('bytes','sha256','git_blob_sha1')}
  members={name:ident(path) for name,path in sorted(files.items())}
  archive=OUT/'original-boot-guest-controls-evidence.tar.xz'
  with tarfile.open(archive,'w:xz',preset=6) as tar:
   for name,path in sorted(files.items()):tar.add(path,arcname=name,recursive=False)
  with tarfile.open(archive,'r:xz') as tar:
   actual=tar.getmembers();assert len(actual)==len(members) and {member.name for member in actual}==set(members)
   for member in actual:
    assert member.isfile();raw=tar.extractfile(member).read();record=members[member.name]
    assert len(raw)==record['bytes'] and digest(raw)==record['sha256'] and blob(raw)==record['git_blob_sha1']
  report.update(status='PASS',archive=ident(archive),members=members,member_count=len(members),
   uncompressed_bytes=sum(row['bytes'] for row in members.values()),archive_member_readback=True,
   source_count=len(source_files),final_guest_executions=6,legacy_rejected_controls=153)
  rp=OUT/'archive-readback.json';rp.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
  results=[github_blob(path) for path in (archive,rp,fp,sp)]
  delivery=dict(schema='heptakernel.observe97-root-evidence-delivery.v1',status='PASS',artifacts=results,
   source_count=len(source_files),member_count=len(members),uncompressed_bytes=report['uncompressed_bytes'],
   full_source_native_build_executed=False,full_runtime_qualified=False,final_guest_executions=6)
  dp=OUT/'delivery.json';dp.write_text(json.dumps(delivery,indent=2,sort_keys=True)+'\n')
  delivery['delivery_blob']=github_blob(dp);print(json.dumps(delivery),flush=True)
 except BaseException as error:
  report['error']=repr(error);(OUT/'failure.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');raise
if __name__=='__main__':main()
