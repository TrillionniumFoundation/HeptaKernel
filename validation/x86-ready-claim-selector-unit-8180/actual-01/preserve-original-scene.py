from pathlib import Path
import base64,gzip,hashlib,io,json,stat,tarfile
p=Path("/workspace/scratch/8180d1087e74/source-review-02/ready-claim-selector-unit-01");out=Path("/workspace/scratch/8180d1087e74/source-review-02/ready-claim-selector-unit-01-custody")
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
actual=json.loads((p/'actual-result.json').read_bytes())
post=json.loads((p/'postcheck-execution.json').read_bytes())
assert actual['status']=='PASS_EXACT_CALLER_ARITHMETIC_SLICE_NATIVE_AND_COMPLETE_LINKED_BYTES'
assert post['terminal']['exit_code']==0 and post['terminal']['chunk_id']=='4b6d3e'
assert ident((p/'actual-result.json').read_bytes())==json.loads(post['terminal']['output'])['report']
saved={};inventory=[]
for f in sorted(p.rglob('*')):
 assert not f.is_symlink()
 if f.is_dir():continue
 assert f.is_file()
 raw=f.read_bytes();assert len(raw)<=1024*1024
 name=str(f.relative_to(p));saved[name]=raw
 inventory.append({'path':name,'original_mode':oct(stat.S_IMODE(f.stat().st_mode)),**ident(raw)})
assert sum(row['bytes'] for row in inventory)<=4*1024*1024
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode='w',format=tarfile.USTAR_FORMAT) as t:
 for row in inventory:
  info=tarfile.TarInfo(row['path']);info.size=row['bytes'];info.mode=int(row['original_mode'],8);info.mtime=0;info.uid=info.gid=0
  t.addfile(info,io.BytesIO(saved[row['path']]))
tarraw=buf.getvalue();gz=gzip.compress(tarraw,compresslevel=9,mtime=0)
assert gzip.decompress(gz)==tarraw
with tarfile.open(fileobj=io.BytesIO(tarraw),mode='r:') as t:
 members=t.getmembers();assert [m.name for m in members]==list(saved)
 for m,row in zip(members,inventory):
  assert m.isfile() and m.mode==int(row['original_mode'],8)
  assert t.extractfile(m).read()==saved[m.name]
for name,raw in saved.items():assert (p/name).read_bytes()==raw
assert not out.exists();out.mkdir(mode=0o700)
b64=base64.b64encode(gz)+b'\n'
(out/'original-scene.tar.gz.base64').write_bytes(b64)
record={'schema':'heptakernel.ready-claim-selector-unit-original-custody.v1','status':'PASS_COMPLETE_ORIGINAL_ARITHMETIC_SLICE_SCENE_RETAINED','actual_result':ident((p/'actual-result.json').read_bytes()),'source_caller_git_blob':actual['source_caller_git_blob'],'pure_slice_git_blob':actual['pure_slice_git_blob'],'files':len(inventory),'bytes':sum(r['bytes'] for r in inventory),'inventory':inventory,'archive':{'tar':ident(tarraw),'gzip':ident(gz),'base64':ident(b64),'all_members_whole_byte_equal':True,'mtime_uid_gid_normalized':True,'original_file_modes_preserved':True},'original_HIA_compiler_calls':2,'original_GCC_driver_calls':1,'original_native_unit_processes':1,'original_finite_target_calls':345052,'custody_new_compiler_calls':0,'custody_new_native_calls':0,'whole_kernel_module_compiled':False,'atomic_claim_invoked':False,'old_stopped_paths_resumed':False,'full_linux_rewrite_complete':False}
raw=(json.dumps(record,indent=2)+'\n').encode();(out/'custody-result.json').write_bytes(raw)
print(json.dumps({'status':record['status'],'files':record['files'],'bytes':record['bytes'],'result':ident(raw),'archive':record['archive']}))
