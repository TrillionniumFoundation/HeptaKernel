import base64,gzip,hashlib,json,os,sys
from pathlib import Path
value=json.loads(sys.stdin.buffer.read())
task=Path(value['config']['task']);task.mkdir(parents=True,exist_ok=False);(task/'tmp').mkdir()
for name,row in value['files'].items():
    path=task/name;assert path.parent==task
    raw=row['content'].encode()
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob_sha1']
    path.write_bytes(raw)
(task/'archive-config.json').write_text(json.dumps(value['config'],indent=2,sort_keys=True)+'\n')
compressed=base64.b64decode(value['supplemental_gzip_base64'],validate=True)
assert hashlib.sha256(compressed).hexdigest()==value['supplemental_gzip_sha256']
(task/'supplemental-inputs.json.gz').write_bytes(compressed)
originals=json.loads(gzip.decompress(compressed));directory=task/'supplemental';directory.mkdir()
assert len(originals['rows'])==len(originals['files'])==26
for row in originals['rows']:
    name=Path(row['name']);assert not name.is_absolute() and '..' not in name.parts
    raw=originals['files'][row['name']].encode()
    assert len(raw)==row['size']
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['sha']
    path=directory/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
(task/'supplemental-manifest.json').write_text(json.dumps(originals['rows'],indent=2,sort_keys=True)+'\n')
py='/data/heptakernel-284970-build/python312-original-release-001/root'
argv=['/usr/bin/bwrap','--ro-bind','/','/','--bind',str(task/'tmp'),'/tmp','--dev','/dev',
 '--bind',str(task),str(task),'--ro-bind',py+'/usr/bin/python3.12','/usr/bin/python3.12',
 '--ro-bind',py+'/usr/lib/python3.12','/usr/lib/python3.12',
 '--unsetenv','LD_LIBRARY_PATH','--unsetenv','LD_PRELOAD',
 '--setenv','PATH','/usr/sbin:/usr/bin:/sbin:/bin','--setenv','LC_ALL','C',
 '--setenv','TMPDIR',str(task/'tmp'),'--chdir',str(task),'--',
 '/usr/bin/python3.12','-I','-S','-B',str(task/'archive-driver.py')]
(task/'archive-bwrap-request.json').write_text(json.dumps(argv,indent=2)+'\n')
os.execv(argv[0],argv)
