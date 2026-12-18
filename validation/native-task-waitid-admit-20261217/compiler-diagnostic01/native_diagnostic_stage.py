import hashlib,json,subprocess,sys
from pathlib import Path
p=json.load(sys.stdin)
W=Path('/data/heptakernel-284970-build/waitid-compiler-diagnostic01-94')
W.mkdir(exist_ok=False);(W/'tmp').mkdir()
raw=p['driver'].encode();assert hashlib.sha256(raw).hexdigest()==p['driver_sha256']
(W/'driver.py').write_bytes(raw)
argv=['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev','--bind',str(W),str(W),'--bind',str(W/'tmp'),'/tmp',
 '--ro-bind','/data/heptakernel-284970-build/python312-original-release-001/root/usr/bin/python3.12','/usr/bin/python3.12',
 '--ro-bind','/data/heptakernel-284970-build/python312-original-release-001/root/usr/lib/python3.12','/usr/lib/python3.12',
 '--unsetenv','LD_PRELOAD','--unsetenv','LD_LIBRARY_PATH','--setenv','PATH','/usr/bin:/bin',
 '--setenv','PYTHONDONTWRITEBYTECODE','1','--setenv','LC_ALL','C','--chdir',str(W),
 '--','/usr/bin/python3.12','-I','-S','-B',str(W/'driver.py')]
(W/'command.json').write_text(json.dumps(argv,indent=2)+'\n')
r=subprocess.run(argv,stdin=subprocess.DEVNULL,timeout=480,check=False)
(W/'status.json').write_text(json.dumps({'exit_code':r.returncode})+'\n')
raise SystemExit(r.returncode)
