#!/usr/bin/env python3
"""Preserve archive upload failures and export immutable evidence for connector delivery."""
import base64,hashlib,json,subprocess,tarfile
from pathlib import Path
BASE=Path('/home/qian-qi/heptakernel-284970-build')
SRC=BASE/'observe97-root-evidence'
OUT=BASE/'observe97-root-evidence-export'
REPO='repos/TrillionniumFoundation/HeptaKernel/git/blobs'
def identity(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest())
def main():
 OUT.mkdir(exist_ok=False)
 report=json.loads((SRC/'archive-readback.json').read_bytes())
 assert report['status']=='PASS' and report['archive_member_readback']
 archive=SRC/'original-boot-guest-controls-evidence.tar.xz'
 assert identity(archive.read_bytes())==report['archive']
 with tarfile.open(archive,'r:xz') as tar:
  members=tar.getmembers()
  assert len(members)==report['member_count']
  for m in members:
   assert m.isfile()
   assert identity(tar.extractfile(m).read())==report['members'][m.name]
 artifacts=[]; uploads=[]
 names=['original-boot-guest-controls-evidence.tar.xz','archive-readback.json','source-freeze.json','summary.json','failure.json']
 for name in names:
  p=SRC/name;b=p.read_bytes();record=dict(name=name,path=str(p),**identity(b),chunks=[])
  for i,off in enumerate(range(0,len(b),49152)):
   piece=b[off:off+49152];q=OUT/(name+'.part'+str(i).zfill(4)+'.b64')
   text=base64.b64encode(piece);q.write_bytes(text)
   record['chunks'].append(dict(path=str(q),offset=off,**identity(piece),text_sha256=hashlib.sha256(text).hexdigest()))
  artifacts.append(record)
 # Try a small deterministic content-addressed write first; never change an original receipt.
 small=SRC/'summary.json';body=json.dumps(dict(encoding='base64',content=base64.b64encode(small.read_bytes()).decode())).encode()
 p=subprocess.run(['/usr/bin/gh','api','--method','POST',REPO,'--input','-'],input=body,capture_output=True,timeout=120)
 attempt=dict(path=str(small),returncode=p.returncode,stdout=p.stdout.decode(errors='replace')[:8192],stderr=p.stderr.decode(errors='replace')[:8192])
 (OUT/'upload-attempt-02.json').write_text(json.dumps(attempt,indent=2,sort_keys=True)+'\n')
 if p.returncode==0:
  reply=json.loads(p.stdout);assert reply['sha']==identity(small.read_bytes())['git_blob_sha1']
  for item in artifacts:
   raw=Path(item['path']).read_bytes()
   body=json.dumps(dict(encoding='base64',content=base64.b64encode(raw).decode())).encode()
   p=subprocess.run(['/usr/bin/gh','api','--method','POST',REPO,'--input','-'],input=body,capture_output=True,timeout=120)
   row=dict(path=item['path'],returncode=p.returncode,stdout=p.stdout.decode(errors='replace')[:8192],stderr=p.stderr.decode(errors='replace')[:8192])
   if p.returncode==0:
    reply=json.loads(p.stdout);assert reply['sha']==item['git_blob_sha1']
    back=subprocess.run(['/usr/bin/gh','api',REPO+'/'+reply['sha']],capture_output=True,timeout=120)
    row['readback_returncode']=back.returncode
    if back.returncode==0:
     fetched=json.loads(back.stdout);assert base64.b64decode(fetched['content'])==raw
     row['blob_sha']=reply['sha'];row['remote_byte_readback']=True
    else:row['readback_stderr']=back.stderr.decode(errors='replace')[:8192]
   uploads.append(row)
   (OUT/'uploads.json').write_text(json.dumps(uploads,indent=2,sort_keys=True)+'\n')
 manifest=dict(schema='heptakernel.observe97-existing-evidence-export.v1',status='PASS',source_count=report['source_count'],member_count=report['member_count'],uncompressed_bytes=report['uncompressed_bytes'],artifacts=artifacts,uploads=uploads,original_archive_job_failed_at_remote_upload=True,original_archive_bytes_and_members_reverified=True)
 (OUT/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
 compact={k:manifest[k] for k in ('status','source_count','member_count','uncompressed_bytes')}
 compact.update(artifacts=[{k:a[k] for k in ('name','bytes','sha256','git_blob_sha1')}|dict(chunks=len(a['chunks'])) for a in artifacts],uploads=uploads,small_upload_attempt=attempt,manifest_path=str(OUT/'manifest.json'))
 print(json.dumps(compact),flush=True)
if __name__=='__main__':main()
