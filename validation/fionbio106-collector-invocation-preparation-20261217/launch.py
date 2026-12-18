import base64,gzip,hashlib,json,os,sys
from pathlib import Path
payload=json.loads(sys.stdin.buffer.read());config=payload['config'];task=Path(config['task'])
task.mkdir(parents=True,exist_ok=False);(task/'tmp').mkdir();source=task/'source';source.mkdir()
for relative,row in payload['published'].items():
    path=source/relative;path.parent.mkdir(parents=True,exist_ok=True);raw=row['content'].encode()
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest()==config['published'][relative]['blob']
    path.write_bytes(raw);path.chmod(0o755 if config['published'][relative]['mode']=='100755' else 0o644)
tree=base64.b64decode(payload['git_tree_base64'],validate=True)
assert hashlib.sha256(tree).hexdigest()==config['git_tree_gzip_sha256']
(task/'runtime-git-tree.json.gz').write_bytes(tree)
for name in ('stage.py','collect.py','launch.py'):(task/name).write_text(payload[name])
(task/'config.json').write_text(json.dumps(config,indent=2,sort_keys=True)+'\n')
(task/'collect-request.json').write_text(json.dumps(payload['collect_request'],indent=2,sort_keys=True)+'\n')
(task/'history-request.json').write_text(json.dumps(payload['history_request'],indent=2,sort_keys=True)+'\n')
for name,raw in payload['original_requests'].items():(task/name).write_text(raw)
(task/'matrix-request.prepared.json').write_text(payload['matrix_request_prepared'])
python_root='/data/heptakernel-284970-build/python312-original-release-001/root'
argv=['/usr/bin/bwrap','--ro-bind','/','/','--dev','/dev','--bind',str(task),str(task),
    '--ro-bind',python_root+'/usr/bin/python3.12','/usr/bin/python3.12',
    '--ro-bind',python_root+'/usr/lib/python3.12','/usr/lib/python3.12',
    '--unsetenv','LD_LIBRARY_PATH','--unsetenv','LD_PRELOAD',
    '--setenv','PATH','/usr/sbin:/usr/bin:/sbin:/bin','--setenv','LC_ALL','C',
    '--setenv','TMPDIR',str(task/'tmp'),'--chdir',str(task),
    '--',config['python_invocation'],'-I','-S','-B',str(task/'stage.py')]
if config['private_tmp_binding']:
    argv=argv[:4]+['--bind',str(task/'tmp'),'/tmp']+argv[4:]
(task/'stage-bwrap-request.json').write_text(json.dumps(argv,indent=2)+'\n')
os.execv(argv[0],argv)
