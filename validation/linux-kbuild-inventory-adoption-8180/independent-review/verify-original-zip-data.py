# SPDX-License-Identifier: MIT
"""Independent saved ZIP/data equality only; no extraction or project execution."""
import hashlib,json,stat,sys,zipfile
from pathlib import Path
def ident(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
def read(p,cap):
 p=Path(p);a=p.lstat();assert stat.S_ISREG(a.st_mode) and a.st_size<=cap
 b=p.read_bytes();z=p.lstat()
 assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns)
 assert len(b)==a.st_size
 return b
assert len(sys.argv)==5
manifest,archive,root,out=map(Path,sys.argv[1:])
mr=read(manifest,16384);assert ident(mr)["git_blob"]=="d6d41680ca40769e5e313345d164750ef07dba6c"
m=json.loads(mr);zr=read(archive,16777216);assert ident(zr)==m["artifact"]
assert m["selected_files"]==9 and m["selected_bytes"]==30746440
rows=[]
with zipfile.ZipFile(archive) as z:
 infos=z.infolist();assert len(infos)==25 and len({x.filename for x in infos})==25
 for e in m["files"]:
  n=e["archive_member"];assert n==e["output_name"] and "/" not in n and "\\" not in n and n not in (".","..")
  f=z.getinfo(n);assert f.file_size==e["bytes"] and f.compress_size==e["compressed_bytes"] and f.compress_type==e["compression"]==8
  assert format(f.CRC,"08x")==e["CRC32"] and stat.S_IFMT(f.external_attr>>16)==stat.S_IFREG
  with z.open(f) as stream:
   b=stream.read(f.file_size+1);assert len(b)==f.file_size and not stream.read(1)
  expected={k:e[k] for k in ("bytes","sha256","git_blob")};assert ident(b)==expected
  assert stat.S_IMODE((root/n).lstat().st_mode)==0o600 and read(root/n,67108864)==b
  rows.append(dict(archive_member=n,restored_name=n,**expected,CRC_read_complete=True,copy_mode="0600"))
assert sorted(p.name for p in root.iterdir())==sorted(x["restored_name"] for x in rows)
assert ident(read(archive,16777216))==m["artifact"] and read(manifest,16384)==mr
result=dict(schema="heptakernel.kbuild-independent-original-zip-join.v1",status="PASS_EXACT_ORIGINAL_ZIP_TO_NINE_SAVED_INPUTS",manifest=ident(mr),archive=ident(zr),original_run=m["original_run"],original_job=m["job"],original_attempt=m["attempt"],original_head=m["head"],artifact_id=m["artifact_id"],archive_members=25,selected_files=9,selected_bytes=sum(x["bytes"] for x in rows),files=rows,selected_CRCs_independently_verified=True,all_other_member_CRCs_replayed=False,network_metadata_requeried=False,filesystem_extraction=False,project_methods=0,consumer_CLI=0,make=0,compiler=0,native=0)
raw=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()
with out.open("xb") as f:f.write(raw)
assert read(out,16384)==raw
print(json.dumps(dict(status=result["status"],result=ident(raw),selected_files=9,selected_bytes=result["selected_bytes"],old_methods=0,consumer_CLI=0)))
