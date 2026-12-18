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
for name,raw in payload['approved_requests'].items():(task/name).write_text(raw)
argv=['/usr/bin/bwrap',*payload['stage_namespace'],
    '--',config['python_invocation'],'-I','-S','-B',str(task/'stage.py')]
(task/'stage-bwrap-request.json').write_text(json.dumps(argv,indent=2)+'\n')
os.execv(argv[0],argv)
