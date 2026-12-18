import hashlib,json,os,stat,sys,urllib.request
from pathlib import Path
packet=json.load(sys.stdin)
W=Path('/data/heptakernel-284970-build/wait-linux-reference-inputs01-99')
W.mkdir(exist_ok=False)
def sha(b):return hashlib.sha256(b).hexdigest()
def git(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def save(p,obj):p.write_text(json.dumps(obj,sort_keys=True,indent=2)+'\n')
report=dict(schema='heptakernel.retained-wait-reference-materialization.v1',status='STARTED',native_entries=0,linux_boots=0,guest_executions=0,original_reference_commit='7ee82a9b39053e8ec4dc35565d805028d395d4d1')
try:
 for row in packet['files']:
  assert row['name'] in ('report.json','archive-manifest.json','artifact-manifest.json')
  raw=row['content'].encode();assert len(raw)==row['bytes'] and sha(raw)==row['sha256'] and git(raw)==row['git_blob']
  (W/row['name']).write_bytes(raw)
 known=Path('/data/heptakernel-284970-build/native106-3d282b5fc6ba/source/validation/process-wait-normal-linux-20261214/complete-evidence.tar.gz')
 if known.exists():
  st=known.lstat();assert stat.S_ISREG(st.st_mode) and not known.is_symlink()
  raw=known.read_bytes();report['retrieval']='existing immutable original3d source file'
 else:
  url='https://raw.githubusercontent.com/TrillionniumFoundation/HeptaKernel/7ee82a9b39053e8ec4dc35565d805028d395d4d1/validation/process-wait-normal-linux-20261214/complete-evidence.tar.gz'
  with urllib.request.urlopen(url,timeout=30) as response:raw=response.read(79045)
  report['retrieval']='one public immutable Git source download'
 assert len(raw)==79044 and sha(raw)=='9129ff4c051af649de1e3cb727aa0af47cc96925be848f40120d80dd24eab28b'
 assert git(raw)=='97f8b3a5812a513053cd99a18858afc874d65a42'
 (W/'complete-evidence.tar.gz').write_bytes(raw)
 identities={}
 for name in ('report.json','archive-manifest.json','artifact-manifest.json','complete-evidence.tar.gz'):
  value=(W/name).read_bytes();identities[name]=dict(bytes=len(value),sha256=sha(value),git_blob=git(value))
 report.update(status='BYTES_MATERIALIZED_AND_REREAD',files=identities,project_verifier_executions=0,archive_extraction=0,independent_reference_verification_pending=True)
except BaseException as error:
 report.update(status='FAIL',error=repr(error));raise
finally:
 save(W/'materialization.json',report);print(json.dumps(report,sort_keys=True))
