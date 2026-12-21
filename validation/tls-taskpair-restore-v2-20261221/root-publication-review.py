from pathlib import Path
import gzip,hashlib,json,os,subprocess,sys,tarfile,time
base=Path('/home/qq/heptakernel-2a79-20261221/tls-taskpair-v2');pub=base/'publish-restore-r1';src=base/'source';out=base/'root-restore-review-r1';os.umask(0o077);out.mkdir()
sha=lambda b:hashlib.sha256(b).hexdigest()
git=lambda b:hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def identity(p):
 p=Path(p);b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b))
receipt=dict(schema='heptakernel.tls-taskpair-restore-v2-root-review.v1',status='FAIL',new_native_subject_calls=0,new_guest_executions=0,actual_task_switches=0,full_linux_acceptance='HOLD',started_unix=time.time())
try:
 manifest=json.loads((pub/'upload-manifest.json').read_bytes());entries=[dict(path=r['repo_path'],sha=r['git_blob']) for r in manifest['files']]
 rows={r['repo_path']:r for r in manifest['files']};checked=[]
 for e in entries:
  r=rows.get(e['path'])
  q=Path(r['local_path']) if r else pub/Path(e['path']).name
  b=q.read_bytes();assert git(b)==e['sha'],e['path']
  if r:assert len(b)==r['bytes'] and sha(b)==r['sha256']
  checked.append(dict(repo_path=e['path'],git_blob=e['sha'],**identity(q)))
 assert len(checked)==16
 inventory=json.loads((pub/'capsule-manifest.json').read_bytes());expected={r['path']:r for r in inventory['members']}
 assert len(expected)==len(inventory['members'])==3465
 archive=pub/'complete-native-capsule.tar.xz';ab=archive.read_bytes();assert len(ab)==5069140 and sha(ab)=='b9dd4c24391128128ac461595a91dd181ca89097f7fd2d35d25b40522a11676b'
 seen=set();raw_total=0
 with tarfile.open(archive,'r:xz') as tf:
  for member in tf:
   assert member.isfile() and member.name not in seen and member.name in expected,member.name
   seen.add(member.name);r=expected[member.name];b=tf.extractfile(member).read()
   assert member.mode==r['mode'] and len(b)==member.size==r['bytes'] and sha(b)==r['sha256'],member.name
   original=Path(r['original_path']);assert original.read_bytes()==b,member.name
   raw_total+=len(b)
 assert seen==set(expected) and raw_total==67874821
 full_reports={}
 for name in ('native-report.json.gz','host-report.json.gz','independent-readback.json.gz'):
  b=gzip.decompress((pub/name).read_bytes());matches=[r['original_path'] for r in expected.values() if r['bytes']==len(b) and r['sha256']==sha(b)]
  assert matches,name
  full_reports[name]=dict(bytes=len(b),sha256=sha(b),matching_originals=matches)
 host=json.loads(gzip.decompress((pub/'host-report.json.gz').read_bytes()))
 assert (pub/'calls.jsonl.gz').read_bytes()==(Path(host['output'])/'calls.jsonl.gz').read_bytes()
 tmp=out/'tmp';tmp.mkdir()
 decoder=Path('/home/qq/heptakernel-2a79-20261221/tls-legacy/binutils244/root/usr/bin/x86_64-linux-gnu-objdump')
 assert identity(decoder)==json.loads(gzip.decompress((pub/'native-report.json.gz').read_bytes()))['stack']['decoder']
 env=dict(os.environ,TMPDIR=str(tmp),PYTHONDONTWRITEBYTECODE='1',PATH=str(decoder.parent)+':/usr/bin:/bin',LD_LIBRARY_PATH='/home/qq/heptakernel-2a79-20261221/tls-legacy/binutils244/root/usr/lib/x86_64-linux-gnu')
 receipt['original_decoder']=identity(decoder)
 receipt['verification_environment']=dict(PATH=env['PATH'],LD_LIBRARY_PATH=env['LD_LIBRARY_PATH'],TMPDIR=str(tmp),PYTHONDONTWRITEBYTECODE='1')
 commands=[
 [sys.executable,'-I','-S','-B',str(src/'tools/author_tls_taskpair_restore_v2.py'),'--check'],
 [sys.executable,'-I','-S','-B',str(src/'tests/tls_taskpair_restore_v2_build_support.py'),'--verify',str(Path(json.loads(gzip.decompress((pub/'native-report.json.gz').read_bytes()))['output'])/'report.json')],
 [sys.executable,'-I','-S','-B',str(src/'tests/test_tls_taskpair_restore_v2_host.py'),'--verify',str(Path(host['output'])/'report.json')]]
 runs=[]
 for i,cmd in enumerate(commands):
  r=subprocess.run(cmd,cwd=src,env=env,capture_output=True,timeout=300)
  so,se=out/f'check-{i}.stdout',out/f'check-{i}.stderr';so.write_bytes(r.stdout);se.write_bytes(r.stderr)
  runs.append(dict(command=cmd,returncode=r.returncode,stdout=identity(so),stderr=identity(se)))
  assert r.returncode==0,(cmd,r.stderr.decode()[-2000:])
 for row in checked:assert identity(row['path'])=={k:row[k] for k in ('path','bytes','sha256')}
 frozen_doc=src/'docs/native-tls-taskpair-restore-v2.md';old_doc=frozen_doc.read_text();old_link='[transfer v2](native-tls-taskpair-restore-v2.md)';new_link='[transfer v2](native-tls-taskpair-transfer-v2.md)';assert old_doc.count(old_link)==1
 canonical_doc=out/'native-tls-taskpair-restore-v2.md';canonical_doc.write_text(old_doc.replace(old_link,new_link));receipt['canonical_document_link_only_correction']=dict(frozen_original=identity(frozen_doc),published_document=identity(canonical_doc),old_link=old_link,new_link=new_link,frozen_source_unchanged=True)
 receipt.update(status='PASS',files=checked,archive=identity(archive),archive_members=len(seen),archive_uncompressed_bytes=raw_total,all_members_originals_modes_verified=True,full_reports=full_reports,commands=runs,observations=host['observations'],source_author_exact=True,source_native_and_host_saved_verifiers_completed=True,ordinary_success_authenticates_origin=False,hardware_restore_qualified=False,default_runtime_connected=False)
except BaseException as exc:receipt['error']=repr(exc);raise
finally:
 receipt['finished_unix']=time.time();(out/'report.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in receipt.items() if k not in ('files','commands','full_reports')},sort_keys=True))
