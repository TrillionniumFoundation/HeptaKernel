from pathlib import Path
import subprocess,hashlib,io,tarfile,json
root=Path('/home/qian-qi/heptakernel-284970-build/work96')
out=Path('/home/qian-qi/heptakernel-284970-build/runtime-audit96/original95')
out.mkdir(parents=True,exist_ok=False)
raw=subprocess.run(['git','cat-file','blob','1c07c818a01be334d2d366fb892b74b5c1cee9cc'],cwd=root,capture_output=True,check=True).stdout
assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='1c07c818a01be334d2d366fb892b74b5c1cee9cc'
archive=out/'original-evidence.tar.xz';archive.write_bytes(raw)
rows=[]
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as t:
 for member in t:
  if member.isdir():continue
  assert member.isfile() and not member.issym() and not member.islnk()
  rel=Path(member.name);assert not rel.is_absolute() and '..' not in rel.parts
  payload=t.extractfile(member).read();assert len(payload)==member.size
  p=out/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(payload)
  assert p.read_bytes()==payload
  rows.append(dict(name=member.name,bytes=len(payload),sha256=hashlib.sha256(payload).hexdigest()))
report=dict(status='PASS',original_git_blob='1c07c818a01be334d2d366fb892b74b5c1cee9cc',archive_sha256=hashlib.sha256(raw).hexdigest(),archive_bytes=len(raw),members=len(rows),files=rows)
(out/'recovery.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({'status':'PASS','members':len(rows),'selected':[r for r in rows if 'inventory' in r['name'] or r['name'].endswith('/report.json') or r['name'].endswith('000.o') or r['name'].endswith('094.o')]},indent=2))
