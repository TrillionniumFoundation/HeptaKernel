#!/usr/bin/env python3
"""Archive78 saved originals; zero subject execution."""
import base64,gzip,hashlib,io,json,os,stat,tarfile
from pathlib import Path
B=Path("/workspace/scratch/8180d1087e74/pmm-weight-kernel-named-01")
Q=Path("/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored/ordinary")
S=Path("/workspace/scratch/8180d1087e74/pmm-weight-kernel-integration-source-01")
D=Path("/workspace/scratch/8180d1087e74/pmm-weight-kernel-named-custody-01")
def ID(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
assert not D.exists();D.mkdir(mode=0o700)
files={}
for prefix,root in [("run",B),("original-compiler-qualification",Q)]:
 for p in sorted(root.rglob("*")):
  assert not p.is_symlink()
  if p.is_dir():continue
  assert stat.S_ISREG(p.stat().st_mode) and p.stat().st_size<=64<<20
  name=prefix+"/"+str(p.relative_to(root));files[name]=(p.read_bytes(),p.stat().st_mode&0o777)
assert len(files)==78
payload=json.loads((S/"prepare-inputs.json").read_bytes())
for r in payload["files"]:
 assert ID(files["run/checkout/"+r["path"]][0])=={k:r[k] for k in ("bytes","sha256","git_blob")}
for r in payload["compiler_directory"]["files"]:
 assert ID(files["original-compiler-qualification/"+r["path"]][0])=={k:r[k] for k in ("bytes","sha256","git_blob")}
rows=[dict(path=n,mode=m,**ID(b)) for n,(b,m) in sorted(files.items())]
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode="w",format=tarfile.USTAR_FORMAT) as tf:
 for r in rows:
  b,m=files[r["path"]];t=tarfile.TarInfo(r["path"]);t.size=len(b);t.mode=m;t.mtime=0;t.uid=t.gid=0;t.uname=t.gname="";tf.addfile(t,io.BytesIO(b))
tar=buf.getvalue();gz=gzip.compress(tar,compresslevel=9,mtime=0);assert gzip.decompress(gz)==tar
with tarfile.open(fileobj=io.BytesIO(gzip.decompress(gz)),mode="r:") as tf:
 members=tf.getmembers();assert len(members)==78
 for m,r in zip(members,rows):
  assert m.isfile() and m.name==r["path"] and m.mode==r["mode"] and tf.extractfile(m).read()==files[m.name][0]
for n,b in [("original-output.tar.gz",gz),("original-output.tar.gz.b64",base64.b64encode(gz)+b"\n")]:
 with (D/n).open("xb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 (D/n).chmod(0o600);assert (D/n).read_bytes()==b
paths={Path("/usr/bin/python3").resolve(),Path("/workspace/scratch/8180d1087e74/views3-local-original-02/transport/original-toolchain.tar.gz")}
for root in [B,Q,S,D]:
 paths.update(p for p in root.rglob("*") if p.is_file())
physical=sum(p.stat().st_size for p in paths);assert physical+(1<<20)<=128<<20
c=dict(schema="heptakernel.pmm-weight-kernel-named-compile-custody.v1",status="COMPLETE_ORIGINAL_BYTES_VERIFIED",
 archive=ID(gz),canonical_base64=ID(base64.b64encode(gz)+b"\n"),tar=ID(tar),
 member_count=78,members=rows,payload_bytes=sum(r["bytes"] for r in rows),
 all20_fixed_inputs_and43_original_qualification_files_reread=True,
 whole_physical_bytes_before_receipt=physical,receipt_reserve_bytes=1<<20,maximum_total_bytes=128<<20,
 physical_scope="Complete run,qualification,preparation,custody roots plus existing49 transport and Python; deduplicated only by identical physical path",
 subject_calls=0)
with (D/"custody.json").open("x") as f:json.dump(c,f,indent=2,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
print(json.dumps(dict(archive=c["archive"],base64=c["canonical_base64"],tar=c["tar"],members=78,payload_bytes=c["payload_bytes"],custody=ID((D/"custody.json").read_bytes()),physical_bytes=physical+(D/"custody.json").stat().st_size,subject_calls=0),sort_keys=True))
