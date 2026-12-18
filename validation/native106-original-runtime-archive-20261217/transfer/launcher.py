import hashlib,json,os,sys
from pathlib import Path
p=json.loads(sys.stdin.buffer.read());task=Path(p['config']['task']);task.mkdir(parents=True,exist_ok=False);(task/'tmp').mkdir()
raw=p['driver'].encode();assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==p['driver_blob']
(task/'driver.py').write_bytes(raw);(task/'config.json').write_text(json.dumps(p['config'],indent=2,sort_keys=True)+'\n')
root='/data/heptakernel-284970-build/python312-original-release-001/root'
argv=['/usr/bin/bwrap','--ro-bind','/','/','--bind',str(task/'tmp'),'/tmp','--dev','/dev','--bind',str(task),str(task),
 '--ro-bind',root+'/usr/bin/python3.12','/usr/bin/python3.12','--ro-bind',root+'/usr/lib/python3.12','/usr/lib/python3.12',
 '--unsetenv','LD_LIBRARY_PATH','--unsetenv','LD_PRELOAD','--setenv','PATH','/usr/sbin:/usr/bin:/sbin:/bin',
 '--setenv','LC_ALL','C','--setenv','TMPDIR',str(task/'tmp'),'--chdir',str(task),
 '--','/usr/bin/python3.12','-I','-S','-B',str(task/'driver.py')]
(task/'bwrap-request.json').write_text(json.dumps(argv,indent=2)+'\n');os.execv(argv[0],argv)
