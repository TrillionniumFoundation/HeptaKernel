import hashlib,json,os,shutil,stat,subprocess,sys,time
from pathlib import Path
packet=json.load(sys.stdin)
W=Path('/data/heptakernel-284970-build/wait-observe-source-preflight01-97')
BASE=Path('/data/heptakernel-284970-build/native106-3d282b5fc6ba/source')
W.mkdir(exist_ok=False)
(W/'tmp').mkdir();(W/'source').mkdir()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def save(path,obj):path.write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')
save(W/'inputs.json',packet)
before={}
for here,dirs,files in os.walk(BASE,followlinks=False):
 rel=Path(here).relative_to(BASE)
 dirs[:]=[d for d in dirs if d!='__pycache__' and not (rel==Path('.') and d in ('build','.git'))]
 for d in dirs:assert not (Path(here)/d).is_symlink()
 for name in sorted(files):
  p=Path(here)/name;st=p.lstat();assert stat.S_ISREG(st.st_mode)
  key=str(p.relative_to(BASE));raw=p.read_bytes();before[key]=sha(raw)
  out=W/'source'/key;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(raw);out.chmod(stat.S_IMODE(st.st_mode))
assert len(before)==3037,len(before)
for item in packet['files']:
 rel=Path(item['path']);assert not rel.is_absolute() and '..' not in rel.parts
 out=W/'source'/rel
 if item['old_git_blob'] is None:
  assert not out.exists()
 else:
  old=out.read_bytes()
  assert hashlib.sha1(b'blob '+str(len(old)).encode()+b'\0'+old).hexdigest()==item['old_git_blob']
 raw=item['content'].encode();assert len(raw)==item['bytes'] and sha(raw)==item['sha256']
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==item['git_blob']
 out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(raw)
after={key:sha((BASE/key).read_bytes()) for key in before}
assert before==after
(W/'driver.py').write_text(packet['driver'])
save(W/'staging.json',dict(status='STAGED',base_source_count=len(before),overlay_source_count=len(packet['files']),
 added_source_count=sum(item['old_git_blob'] is None for item in packet['files']),
 replaced_source_count=sum(item['old_git_blob'] is not None for item in packet['files']),
 original_sources_unchanged=True,base_source_commit=packet['base_source_commit'],
 published_component_commit=packet['component_commit'],published_component_tree=packet['component_tree'],
 full_git_checkout=False,driver_sha256=sha((W/'driver.py').read_bytes()),kernel_execution=0))
prefix=['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev',
 '--bind',str(W),str(W),'--bind',str(W/'tmp'),'/tmp',
 '--ro-bind','/data/heptakernel-284970-build/python312-original-release-001/root/usr/bin/python3.12','/usr/bin/python3.12',
 '--ro-bind','/data/heptakernel-284970-build/python312-original-release-001/root/usr/lib/python3.12','/usr/lib/python3.12',
 '--unsetenv','LD_PRELOAD','--unsetenv','LD_LIBRARY_PATH',
 '--setenv','PATH','/usr/sbin:/usr/bin:/sbin:/bin','--setenv','LC_ALL','C',
 '--setenv','PYTHONDONTWRITEBYTECODE','1','--setenv','TMPDIR',str(W/'tmp'),
 '--chdir',str(W/'source'),'--','/usr/bin/python3.12','-I','-S','-B',str(W/'driver.py')]
save(W/'isolated-command.json',dict(argv=prefix,timeout_seconds=480))
completed=subprocess.run(prefix,stdin=subprocess.DEVNULL,timeout=480,check=False)
save(W/'isolated-status.json',dict(exit_code=completed.returncode))
raise SystemExit(completed.returncode)
