from pathlib import Path
import base64, hashlib, io, json, lzma, os, stat, tarfile
TASK=Path("/tmp/heptakernel-hia-library-hweight-8180-01")
SEAL=Path(__file__).resolve().parent
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+bytes([0])+b).hexdigest()}
def read(p):
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink() and s.st_size<=64*1024**2
 b=p.read_bytes();t=p.lstat();assert (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns)
 return b,stat.S_IMODE(t.st_mode)
def row(p):
 b,mode=read(p);return {"path":str(p),"mode":mode,**ident(b)}
def same(a,b):
 return all(a[k]==b[k] for k in ("bytes","sha256","git_blob"))
raw,_=read(TASK/"execution-inputs.json");assert ident(raw)["git_blob"]=="24d83cc21865bc457ec1d37e160ea7f489ebf92a"
post=[]
for x in json.loads(raw)["files"]:
 r=row(Path(x["path"]));assert same(r,x) and r["mode"]==x["mode"];post.append(r)
assert len(post)==34
raw,_=read(TASK/"ordinary-output-01/report.json");assert ident(raw)["git_blob"]=="00488ebcf8ad009e915541d375b6f23e5caeb1ca";report=json.loads(raw)
assert report["status"]=="PASS" and report["compiler_calls"]==report["compiler_attempts"]==2 and len(report["commands"])==2
raw,_=read(TASK/"root-original-execution.json");assert ident(raw)["git_blob"]=="534ede8dd03bc67377e97482f7cf260cd3c7fe3e"
obj,_=read(TASK/"ordinary-output-01/objects/sw-hweight.o");assert ident(obj)["git_blob"]=="7ff667c6dd3c6055aad27f1f672eb0c7ee9b3f02"
for cmd in report["commands"]:
 assert cmd["exit_code"]==0 and cmd["component"]=="sw-hweight"
 out,_=read(Path(cmd["stdout_path"]));err,_=read(Path(cmd["stderr_path"]));assert out==obj and err==b""
inputs=[]
for parent,dirs,files in os.walk(TASK/"ordinary-output-01",followlinks=False):
 dirs.sort();files.sort()
 for n in dirs:assert not (Path(parent)/n).is_symlink()
 for n in files:
  p=Path(parent)/n;inputs.append(("task/"+str(p.relative_to(TASK)),p))
for n in ("root-original-execution.json","root-actual-review.json"):inputs.append(("task/"+n,TASK/n))
inputs.append(("sealing/seal_saved_hweight.py",Path(__file__).resolve()))
assert len(inputs)<96 and len({n for n,_ in inputs})==len(inputs)
members=[];saved={};bio=io.BytesIO()
with tarfile.open(fileobj=bio,mode="w",format=tarfile.USTAR_FORMAT) as tf:
 for name,p in sorted(inputs):
  b,mode=read(p);ti=tarfile.TarInfo(name);ti.mode=mode;ti.size=len(b);tf.addfile(ti,io.BytesIO(b))
  members.append({"name":name,"source_path":str(p),"mode":mode,**ident(b)});saved[name]=b
tar=bio.getvalue();assert len(tar)<8*1024**2
xz=lzma.compress(tar,format=lzma.FORMAT_XZ,preset=6)
dec=lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=64*1024**2)
unpacked=dec.decompress(xz,max_length=8*1024**2);assert dec.eof and not dec.unused_data and unpacked==tar
with tarfile.open(fileobj=io.BytesIO(unpacked),mode="r:") as tf:
 seen=set()
 for info in tf:
  assert info.isfile() and info.name in saved and info.name not in seen
  expected=next(x for x in members if x["name"]==info.name)
  assert info.mode==expected["mode"] and tf.extractfile(info).read()==saved[info.name];seen.add(info.name)
 assert len(seen)==len(members)
archive=SEAL/"actual-delta.tar.xz"
with archive.open("xb") as f:assert f.write(xz)==len(xz)
encoded=base64.b64encode(xz).decode();parts=[]
for i in range(0,len(encoded),65536):
 p=SEAL/("transport-"+str(i//65536+1).zfill(3)+".b64");b=(encoded[i:i+65536]+"\n").encode()
 with p.open("xb") as f:assert f.write(b)==len(b)
 parts.append(row(p))
assert base64.b64decode("".join(Path(x["path"]).read_text().strip() for x in parts),validate=True)==xz
physical={x["path"]:x for x in post}
for _,p in inputs:physical[str(p)]=row(p)
physical[str(archive)]=row(archive)
for p in parts:physical[p["path"]]=p
physical_bytes=sum(x["bytes"] for x in physical.values());charged=physical_bytes+len(tar)+4*1024**2
assert charged<128*1024**2
result={"schema":"heptakernel.library-hweight-actual-delta-custody.v1","status":"COMPLETE_SELECTED_BUILD_OUTPUTS_AND_ORIGINAL_INPUTS_PASS","post_original_inputs":post,"all34_original_input_bytes_and_modes_unchanged":True,"members":members,"archive":row(archive),"tar":ident(tar),"transport_parts":parts,"member_payload_bytes":sum(x["bytes"] for x in members),"physical_bytes":physical_bytes,"tar_and_4MiB_receipt_reserve_budget_bytes":charged,"maximum_bytes":128*1024**2,"new_subject_calls":0,"actual_prior_compiler_calls":2,"actual_GCC_calls":0,"actual_native_calls":0,"actual_guest_calls":0,"nine_all_build_executed":False,"nine_fixture_executed":False,"old_qualification_files_rearchived":False,"output_scope":"New selected sw-hweight output directory, ROOT receipts and this saved-data method; prior frozen source inputs bound through all post identities."}
out=(json.dumps(result,indent=2,sort_keys=True)+"\n").encode()
with (SEAL/"custody.json").open("xb") as f:assert f.write(out)==len(out)
print(json.dumps({"status":result["status"],"members":len(members),"archive":ident(xz),"tar":ident(tar),"custody":ident(out),"transport_parts":parts,"charged_bytes":charged,"new_subject_calls":0},sort_keys=True))
