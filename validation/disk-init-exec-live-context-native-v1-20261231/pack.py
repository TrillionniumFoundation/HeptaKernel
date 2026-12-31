import hashlib,json,os,pathlib,shutil,stat,sys,tarfile,traceback
root=pathlib.Path('/home/qq/heptakernel-a10c-exec-live-context-v1')
out=pathlib.Path('/home/qq/heptakernel-a10c-exec-live-context-publication-v1')
def ident(p):
 b=p.read_bytes();return {'path':str(p),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
report={'schema':'heptakernel.exec-live-context-evidence-readback.v1','status':'FAIL'}
try:
 build=json.loads((root/'build-r1/report.json').read_bytes())
 native=json.loads((root/'native-r1/report.json').read_bytes())
 controls=json.loads((root/'controls-r1/report.json').read_bytes())
 assert build['status']==native['status']==controls['status']=='PASS'
 assert native['native_subject_calls']==837 and controls['wrong_native_subject_calls']==3
 assert build['hia_compiler_invocations']+controls['new_hia_compiler_invocations']==6
 compiler=pathlib.Path(build['compiler']['path'])
 assert ident(compiler)['sha256']==build['compiler']['sha256']
 cdir=root/'used-compiler';cdir.mkdir(exist_ok=False)
 shutil.copyfile(compiler,cdir/'compiler-rebuilt-2');os.chmod(cdir/'compiler-rebuilt-2',stat.S_IMODE(compiler.stat().st_mode))
 report['compiler_binary']=ident(cdir/'compiler-rebuilt-2')
 expected=build['compiler_qualification']['report_sha256']
 matches=[p for p in compiler.parent.glob('*.json') if p.is_file() and ident(p)['sha256']==expected]
 assert len(matches)==1,('original compiler report match',len(matches))
 shutil.copyfile(matches[0],cdir/matches[0].name);os.chmod(cdir/matches[0].name,stat.S_IMODE(matches[0].stat().st_mode))
 report['original_compiler_report']=ident(cdir/matches[0].name)
 members={}
 paths=[root]+sorted(root.rglob('*'))
 for p in paths:
  s=p.lstat();name='work'+('/'+str(p.relative_to(root)) if p!=root else '')
  row={'path':name,'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid,'mtime_ns':s.st_mtime_ns}
  if stat.S_ISDIR(s.st_mode):row['type']='directory'
  else:
   assert stat.S_ISREG(s.st_mode),('unexpected input kind',str(p));row.update(type='file',**{k:v for k,v in ident(p).items() if k!='path'})
  members[name]=row
 archive=out/'evidence.tar.xz'
 with tarfile.open(archive,'w:xz',preset=6) as tar:
  for p in paths:tar.add(p,arcname='work'+('/'+str(p.relative_to(root)) if p!=root else ''),recursive=False)
 seen=set()
 with tarfile.open(archive,'r:xz') as tar:
  for entry in tar:
   assert entry.name not in seen;seen.add(entry.name);row=members[entry.name]
   assert (entry.mode,entry.uid,entry.gid)==(row['mode'],row['uid'],row['gid'])
   if row['type']=='directory':assert entry.isdir()
   else:
    assert entry.isfile() and entry.size==row['bytes']
    data=tar.extractfile(entry).read()
    assert len(data)==row['bytes'] and hashlib.sha256(data).hexdigest()==row['sha256']
 assert seen==set(members)
 for p in paths:
  name='work'+('/'+str(p.relative_to(root)) if p!=root else '');row=members[name];s=p.lstat()
  assert (stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid,s.st_mtime_ns)==(row['mode'],row['uid'],row['gid'],row['mtime_ns'])
  if row['type']=='file':assert ident(p)['sha256']==row['sha256']
 index={'schema':'heptakernel.exec-live-context-native-evidence.v1','archive':ident(archive),
   'complete_archive_bytes_modes_owners_readback':True,'entries':len(members),'files':sum(r['type']=='file' for r in members.values()),
   'raw_file_bytes':sum(r.get('bytes',0) for r in members.values()),'members':list(members.values()),
   'correct_native_calls':837,'wrong_native_calls':3,'hia_compiler_invocations':6,'optimization_refusals':6,
   'guest_executions':0,'hardware_publications':0,'default_runtime_adopted':False,'runtime_qualified':False,'full_linux_acceptance':'HOLD'}
 (out/'index.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n')
 report.update(status='PASS',archive=ident(archive),index=ident(out/'index.json'),entries=index['entries'],files=index['files'],raw_file_bytes=index['raw_file_bytes'])
 files=[]
 for relative in ['src/disk_init_exec_live_context_v1.hepta','tools/author_disk_init_exec_live_context_v1.py',
                  'tools/build_disk_init_exec_live_context_v1.py','tests/test_disk_init_exec_live_context_v1.py',
                  'compatibility/disk-init-exec-live-context-v1-abi.json','docs/disk-init-exec-live-context-v1.md']:
  files.append({'repository_path':relative,'mode':'100644',**ident(root/'source'/relative)})
 prefix='validation/disk-init-exec-live-context-native-v1-20261231/'
 for name in ['evidence.tar.xz','index.json']:files.append({'repository_path':prefix+name,'mode':'100644',**ident(out/name)})
 (out/'publication-manifest.json').write_text(json.dumps({'schema':'heptakernel.exec-live-context-publication.v1','files':files,'status':'READY_FOR_ROOT_REVIEW','actual_hia_compiler_invocations':6,'correct_native_calls':837,'wrong_native_calls':3,'guest_executions':0,'hardware_publications':0,'default_runtime_adopted':False},indent=2,sort_keys=True)+'\n')
except BaseException as e:report.update(error=repr(e),traceback=traceback.format_exc())
finally:(out/'readback.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(report),flush=True)
sys.exit(0 if report['status']=='PASS' else 1)
