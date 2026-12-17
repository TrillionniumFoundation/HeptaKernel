from pathlib import Path
import ast,hashlib,json,os,stat,sys,time
root=Path('/home/qian-qi/heptakernel-284970-build/work99-get')
out=Path('/data/heptakernel-284970-build/tls99-final-source-install03');out.mkdir(exist_ok=False)
files=json.loads(sys.stdin.buffer.read())
expected={"tools/build_disk_init_runtime.py":"0889ba2d334ecd3302f17f475f271b7ff5afa4bb8841f1eb02ae4675d977fd13",".github/workflows/native-ext2-vfs-syscall.yml":"eb2efef934656f73f83631ba0286c75c5cf1b9e2b9c9bfda78df050441e0577c",".github/workflows/native-disk-init-callback-observe.yml":"b5bf3fac8d9d17353f5cdc66d02873d5de572ba22e521f5c0ab4b4c476b86ac6"}
identities={"tools/build_disk_init_runtime.py":{"path":"tools/build_disk_init_runtime.py","bytes":192023,"sha256":"c224b5afa647f27de39cf5018529e6e27604cbfda8601bc8a99bc313b36728c1","git_blob":"47b855974c08037d96398887fabb23d2a15d3a8e"},".github/workflows/native-ext2-vfs-syscall.yml":{"path":".github/workflows/native-ext2-vfs-syscall.yml","bytes":232852,"sha256":"7737c00d5e1f058bf3750b0f90d13d5a8b1ee62b6c64922aa3848a3a04142a1e","git_blob":"412be438e2f577ae987a88f7c793d2e6d55297ce"},".github/workflows/native-disk-init-callback-observe.yml":{"path":".github/workflows/native-disk-init-callback-observe.yml","bytes":31132,"sha256":"2cb68759298334c3c4cf5eadcd7bb922b9246bc9f11fb93936f730745d870626","git_blob":"27c0efb11104cdfd62fe030f559dbd62ada3c29c"}}
report=dict(schema='heptakernel.tls99-final-source-install.v1',status='RUNNING',files=[],native_executions=0,guest_executions=0)
def save():(out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
try:
 assert set(files)==set(expected)==set(identities)
 for name,source in files.items():
  p=root/name;s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1
  before=p.read_bytes();after=source.encode();assert hashlib.sha256(before).hexdigest()==expected[name],name
  assert len(after)==identities[name]['bytes'] and hashlib.sha256(after).hexdigest()==identities[name]['sha256'],name
  if name.endswith('.py'):ast.parse(after)
  backup=out/'originals'/name;backup.parent.mkdir(parents=True,exist_ok=True);backup.write_bytes(before)
 save()
 for name,source in files.items():
  p=root/name;assert hashlib.sha256(p.read_bytes()).hexdigest()==expected[name]
  tmp=p.with_name(p.name+'.root99-install03.tmp');assert not tmp.exists()
  tmp.write_text(source);tmp.chmod(0o644);os.replace(tmp,p)
  assert p.read_bytes()==source.encode()
  report['files'].append(dict(path=name,before_sha256=expected[name],after=identities[name]));save()
 report.update(status='PASS',observed_unix_ns=time.time_ns())
except BaseException as error:report.update(status='FAIL',error=repr(error));raise
finally:save();print(json.dumps(report))
