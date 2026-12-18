import hashlib,json,subprocess,sys
from pathlib import Path
packet=json.load(sys.stdin)
W=Path('/data/heptakernel-284970-build/waitid-normal-linux01-102')
W.mkdir(exist_ok=False);(W/'tmp').mkdir();(W/'source').mkdir();(W/'linux-source').mkdir()
def save(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
save(W/'inputs.json',packet)
for label,items in (('source',packet['files']),('linux-source',packet['linux_files'])):
 for item in items:
  relative=Path(item['path']);assert not relative.is_absolute() and '..' not in relative.parts
  raw=item['content'].encode();assert len(raw)==item['bytes'] and hashlib.sha256(raw).hexdigest()==item['sha256']
  assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==item['git_blob']
  path=W/label/relative;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
(W/'driver.py').write_text(packet['driver'])
save(W/'staging.json',dict(source_commit=packet['source_commit'],source_tree=packet['source_tree'],additional_sources=4,pinned_primary_sources=3,original_component_copied=False,original_component_written=False,full_git_checkout=False,driver_sha256=hashlib.sha256((W/'driver.py').read_bytes()).hexdigest()))
argv=['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev','--bind',str(W),str(W),'--bind',str(W/'tmp'),'/tmp',
 '--ro-bind',str(W/'source'),str(W/'source'),'--ro-bind',str(W/'linux-source'),str(W/'linux-source'),
 '--ro-bind','/data/heptakernel-284970-build/python312-original-release-001/root/usr/bin/python3.12','/usr/bin/python3.12',
 '--ro-bind','/data/heptakernel-284970-build/python312-original-release-001/root/usr/lib/python3.12','/usr/lib/python3.12',
 '--unsetenv','LD_PRELOAD','--unsetenv','LD_LIBRARY_PATH','--setenv','PATH','/usr/sbin:/usr/bin:/sbin:/bin',
 '--setenv','LC_ALL','C','--setenv','PYTHONDONTWRITEBYTECODE','1','--setenv','TMPDIR',str(W/'tmp'),
 '--chdir',str(W/'source'),'--','/usr/bin/python3.12','-I','-S','-B',str(W/'driver.py')]
save(W/'isolated-command.json',dict(argv=argv,timeout_seconds=3900))
result=subprocess.run(argv,stdin=subprocess.DEVNULL,timeout=3900,check=False)
save(W/'isolated-status.json',dict(exit_code=result.returncode));raise SystemExit(result.returncode)
