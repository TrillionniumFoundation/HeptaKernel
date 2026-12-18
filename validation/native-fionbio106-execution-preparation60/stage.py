import ast,hashlib,json,sys
from pathlib import Path
data=json.load(sys.stdin)
D=Path(data['campaign_root'])
A=D/'evidence'/'qualification-preparation60'
assert D==Path('/data/heptakernel-284970-build/native106-3d282b5fc6ba')
rows=[]
for item in data['files']:
 assert item['name'] in ('matrix.py','original-nonblock-histories.py')
 raw=item['content'].encode()
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==item['sha']
 ast.parse(item['content'])
 rows.append((item,raw))
A.mkdir()
for item,raw in rows:
 path=A/item['name']
 with path.open('xb') as stream:stream.write(raw)
 path.chmod(0o444)
 assert path.read_bytes()==raw
report=dict(schema='heptakernel.native106-qualification-driver-preparation.v1',status='SOURCE_STAGED_ONLY',
 source_commit='3d282b5fc6bad2127f00188ec6ce27c4be43793a',
 source_tree='6a8c729a4330614982f5e426e0e82cc92aabe204',
 frozen_source_modified=False,native_builds_started=0,guest_executions=0,
 scripts=[dict(path=str(A/item['name']),bytes=len(raw),git_blob_sha1=item['sha'],sha256=hashlib.sha256(raw).hexdigest()) for item,raw in rows],
 runtime_prerequisite='build01/summary.json must be BUILT_AND_INDEPENDENTLY_VERIFIED')
with (A/'report.json').open('x') as stream:json.dump(report,stream,indent=2,sort_keys=True);stream.write('\n')
print(json.dumps(report,sort_keys=True))
