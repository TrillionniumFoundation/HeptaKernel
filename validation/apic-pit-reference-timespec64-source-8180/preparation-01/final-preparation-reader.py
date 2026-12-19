import json,os,stat,hashlib
from pathlib import Path
base=Path('/tmp/heptakernel-8180-pit-timespec-preparation-r-01')
root=Path('/tmp/heptakernel-8180-pit-timespec-static-r-01')
runtime_before=json.loads("{\n  \"schema\": \"heptakernel.pit-timespec64-preparation-preflight.v1\",\n  \"cwd\": \"/tmp\",\n  \"fresh_roots\": [\n    {\n      \"path\": \"/tmp/heptakernel-8180-pit-timespec-preparation-r-01\",\n      \"exists\": false\n    },\n    {\n      \"path\": \"/tmp/heptakernel-8180-pit-timespec-static-r-01\",\n      \"exists\": false\n    }\n  ],\n  \"runtime\": [\n    {\n      \"path\": \"/usr/bin/timeout\",\n      \"realpath\": \"/usr/bin/timeout\",\n      \"bytes\": 47984,\n      \"sha256\": \"6ca1891dfc0b05d7680770c2884c0391b92467c7bb6500a5c84677e6481739f1\",\n      \"mode\": 33261,\n      \"device\": 27,\n      \"inode\": 9223372036855072965,\n      \"mtime_ns\": \"1749050045000000000\",\n      \"ctime_ns\": \"1749050045000000000\"\n    },\n    {\n      \"path\": \"/usr/bin/env\",\n      \"realpath\": \"/usr/bin/env\",\n      \"bytes\": 56144,\n      \"sha256\": \"eb1c64bbc9908afcdf8cb48524f17112d8dd76a249f80dee2f01da14747b3b6e\",\n      \"mode\": 33261,\n      \"device\": 27,\n      \"inode\": 9223372036855070518,\n      \"mtime_ns\": \"1749050045000000000\",\n      \"ctime_ns\": \"1749050045000000000\"\n    },\n    {\n      \"path\": \"/opt/codex/runtimes/codex-primary-runtime/dependencies/node/bin/node\",\n      \"realpath\": \"/opt/codex/runtimes/codex-primary-runtime/dependencies/node/bin/node\",\n      \"bytes\": 129068136,\n      \"sha256\": \"564f3d4289b0ce68b048c6ec3555e7b37154ff4419409c7f1319ab211609d9cd\",\n      \"mode\": 33261,\n      \"device\": 27,\n      \"inode\": 9223372036854831860,\n      \"mtime_ns\": \"1797478661000000000\",\n      \"ctime_ns\": \"1797478661000000000\"\n    },\n    {\n      \"path\": \"/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3\",\n      \"realpath\": \"/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3.12\",\n      \"bytes\": 13363368,\n      \"sha256\": \"ffa91f4fb142089dcfe1b2b874ce8641ef1a6f55c2505b8a81ca687ed7b8e796\",\n      \"mode\": 33261,\n      \"device\": 27,\n      \"inode\": 9223372036854867659,\n      \"mtime_ns\": \"1797478661000000000\",\n      \"ctime_ns\": \"1797478661000000000\"\n    }\n  ],\n  \"checker_calls\": 0,\n  \"syntax_calls\": 0\n}\n")['runtime']
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def stable(s):
 return {'device':s.st_dev,'inode':s.st_ino,'bytes':s.st_size,'mode':s.st_mode,'links':s.st_nlink,'mtime_ns':str(s.st_mtime_ns),'ctime_ns':str(s.st_ctime_ns)}
materialization=(base/'materialization.json').read_bytes()
assert ident(materialization)['git_blob']=='e4ff233b5d99688d4bcd24bc7fb84cad18d8cc57'
report=json.loads(materialization)
rows=[]
for row in report['file_receipts']:
 p=Path(row['copy_final_read']['path']);s0=p.lstat()
 assert stat.S_ISREG(s0.st_mode) and s0.st_nlink==1 and stat.S_IMODE(s0.st_mode)==0o600 and not p.is_symlink()
 b=p.read_bytes();s1=p.lstat()
 assert stable(s0)==stable(s1)==row['copy_final_read']['stat'] and ident(b)==row['source_identity']
 rows.append({'role':row['role'],'relative_path':row['relative_path'],'identity':ident(b),'prepared_before':row['copy_final_read']['stat'],'after_syntax':stable(s1),'whole_and_stable_equal':True})
assert len(rows)==17 and sum(x['identity']['bytes'] for x in rows)==231453
expected_files={row['relative_path'] for row in rows}
actual_files={str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()}
assert actual_files==expected_files and not any(p.is_symlink() for p in root.rglob('*'))
streams=[]
for name in ['materialization.stdout','materialization.stderr','syntax.stdout','syntax.stderr']:
 p=base/name;s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not p.is_symlink()
 b=p.read_bytes();assert len(b)<=16384
 if name!='materialization.stdout':assert not b
 streams.append({'path':str(p),'name':name,**ident(b),'mode':stat.S_IMODE(s.st_mode),'complete_text':b.decode('utf-8')})
runtime=[]
for old in runtime_before:
 p=Path(old['path']);s=p.stat();h=hashlib.sha256()
 with p.open('rb') as f:
  while True:
   b=f.read(1048576)
   if not b:break
   h.update(b)
 now={'path':str(p),'realpath':os.path.realpath(p),'bytes':s.st_size,'sha256':h.hexdigest(),'mode':s.st_mode,'device':s.st_dev,'inode':s.st_ino,'mtime_ns':str(s.st_mtime_ns),'ctime_ns':str(s.st_ctime_ns)}
 assert now==old
 runtime.append({'before':old,'after':now,'equal':True})
fresh=[str(root/x) for x in ['data-01','static.stdout','static.stderr']]
assert all(not os.path.lexists(p) for p in fresh)
assert not (base/'materialization-failure.json').exists()
result={'schema':'heptakernel.pit-timespec64-final-static-preparation.v1','status':'SEVENTEEN_COMPLETE_INPUTS_AND_SYNTAX_ONLY_VERIFIED','materialization_identity':ident(materialization),'files':17,'bytes':231453,'all_seventeen_before_after':rows,'runtime_before_after':runtime,'complete_streams':streams,'fresh_absent':fresh,'materialization_failure_marker_absent':True,'syntax_calls':1,'checker_calls':0,'old_method_calls':0,'HIA_compiler_device_target_guest_calls':0}
raw=(json.dumps(result,indent=2)+'\n').encode()
p=base/'final-preparation.json';fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
try:
 os.fchmod(fd,0o600)
 view=memoryview(raw)
 while view:
  n=os.write(fd,view);assert n>0;view=view[n:]
 os.fsync(fd)
finally:os.close(fd)
assert p.read_bytes()==raw
print(json.dumps({'status':result['status'],'report':{'path':str(p),**ident(raw),'complete_text':raw.decode()},'checker_calls':0,'syntax_calls':1},indent=2))
