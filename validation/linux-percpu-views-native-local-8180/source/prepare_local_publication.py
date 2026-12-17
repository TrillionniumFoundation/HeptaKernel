from pathlib import Path
import hashlib,json,base64
root=Path('/workspace/scratch/8180d1087e74/percpu-native-work')
out=root/'local-publication-01'
out.mkdir(mode=0o700)
def identity(raw):
 return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
index=[]
prefix='validation/linux-percpu-views-native-local-8180/'
for attempt in (1,2,3):
 a=root/f'local-native-{attempt:02d}'
 p=root/f'local-native-parent-{attempt:02d}'
 texts=[(a/'archive-manifest.json','archive-manifest.json'),(p/'start.json','parent-start.json'),(p/'result.json','parent-result.json'),(p/'stdout','parent.stdout'),(p/'stderr','parent.stderr')]
 texts += [(a/'run'/('report.json' if attempt==3 else 'failure.json'),'report.json' if attempt==3 else 'failure.json')]
 if attempt>=2:
  for rel in ('invocations.jsonl','environment/before.json','streams/native-build.stderr','streams/native-build.stdout','streams/gcc-version.stdout','streams/gcc-version.stderr','streams/gcc-target.stdout','streams/gcc-target.stderr','native/products/percpu-views-ABI-harness.i','native/products/percpu-views-ABI-harness.s'):
   texts.append((a/'run'/rel,'original/'+rel))
 if attempt==3:
  for rel in ('observations/native-results.json','environment/after.json'):
   texts.append((a/'run'/rel,'original/'+rel))
 for path,rel in texts:
  raw=path.read_bytes()
  raw.decode('utf-8')
  index.append({'local':str(path),'path':prefix+f'attempt-{attempt:02d}/'+rel,'encoding':'utf-8',**identity(raw)})
 raw=(a/'evidence.tar.gz').read_bytes()
 b64=base64.b64encode(raw)+b'\n'
 bp=out/f'archive-{attempt:02d}.b64'
 bp.write_bytes(b64)
 index.append({'local':str(bp),'path':prefix+f'attempt-{attempt:02d}/evidence.tar.gz.b64','encoding':'utf-8',**identity(b64)})
 index.append({'local':str(bp),'path':prefix+f'attempt-{attempt:02d}/evidence.tar.gz','encoding':'base64',**identity(raw)})
for name in ('run_local_once.py','run_local_once_02.py','run_local_once_03.py','launch_local_once.py','launch_local_once_02.py','launch_local_once_03.py'):
 p=root/name
 raw=p.read_bytes()
 index.append({'local':str(p),'path':prefix+'source/'+name,'encoding':'utf-8',**identity(raw)})
p=Path('/usr/include/linux/limits.h');raw=p.read_bytes()
index.append({'local':str(p),'path':prefix+'inputs/linux-limits.h','encoding':'utf-8',**identity(raw)})
(out/'index.json').write_text(json.dumps(index,sort_keys=True,indent=2)+'\n')
print(json.dumps({'files':len(index),'index':str(out/'index.json'),'total_identity_bytes':sum(x['bytes'] for x in index)},sort_keys=True))
