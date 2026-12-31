import hashlib,io,json,pathlib,stat,tarfile
root=pathlib.Path('/home/qq/HeptaKernel-work-532aafcf-20261231/exec-frame-static-proof-v1')
out=root/'refusal-package-01';out.mkdir(exist_ok=False)
inputs={str(p.relative_to(root)):p for n in ('attempt-01','attempt-02') for p in sorted((root/n).rglob('*')) if p.is_file()}
for n in ('tools/build_disk_init_exec_frame_reserve_static_v1.py','tools/check_disk_init_exec_frame_reserve_stack_v1.py','tools/check_disk_init_boot_stack.py','compatibility/disk-init-boot-stack-abi.json'):inputs['source-checkpoint/'+n]=root/'source'/n
rows=[];archive=out/'complete-refusal.tar.xz'
with tarfile.open(archive,'w:xz',preset=6,format=tarfile.PAX_FORMAT) as tar:
 for n,p in sorted(inputs.items()):
  assert not p.is_symlink()
  b=p.read_bytes();m=stat.S_IMODE(p.stat().st_mode)
  rows.append(dict(path=n,bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),mode=m))
  i=tarfile.TarInfo(n);i.size=len(b);i.mode=m;i.mtime=0;i.uid=i.gid=0;i.uname=i.gname=''
  tar.addfile(i,io.BytesIO(b))
raw=archive.read_bytes();parts=[]
for j,at in enumerate(range(0,len(raw),61440)):
 b=raw[at:at+61440];n='complete-refusal.tar.xz.part-'+str(j).zfill(4);(out/n).write_bytes(b)
 parts.append(dict(path=n,bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()))
index=dict(schema='heptakernel.exec-frame-reserve-static-refusal-archive.v1',source_checkpoint='8960700b3c20c3dd6bcb464a7618825295185a37',owner_source_commit='13f535de77b4e22ebb565691bea2321ac11f0df8',archive=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),parts=parts),members=rows,regular_member_count=len(rows),total_member_bytes=sum(r['bytes'] for r in rows),compile_result='FAIL',compiler_launches=1,owner_elf_produced=False,stack_analysis_executed=False,native_subject_executions=0,guest_executions=0,runtime_qualified=False,default_runtime_adopted=False,full_linux_acceptance='HOLD')
(out/'archive-index.json').write_text(json.dumps(index,separators=(',',':'),sort_keys=True)+'\n')
with tarfile.open(archive,'r:xz') as tar:
 ms=tar.getmembers();assert len(ms)==len(rows)
 for m,r in zip(ms,rows):
  assert m.isreg() and m.name==r['path'] and m.mode==r['mode']
  b=tar.extractfile(m).read();assert len(b)==r['bytes'] and hashlib.sha256(b).hexdigest()==r['sha256'] and b==inputs[r['path']].read_bytes()
record=dict(status='PASS',regular_member_count=len(rows),total_member_bytes=index['total_member_bytes'],archive_bytes=len(raw),archive_sha256=hashlib.sha256(raw).hexdigest(),parts=len(parts),every_original_member_reread=True,bytes_and_modes_equal=True,target_executions=0)
(out/'archive-readback.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n');print(json.dumps(record));print(json.dumps({'index_bytes':(out/'archive-index.json').stat().st_size,'output':str(out)}))
