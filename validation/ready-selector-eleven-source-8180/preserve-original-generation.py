#!/usr/bin/env python3
"""Preserve one completed source-data derivation; never replay its producer."""
from pathlib import Path
import ast,base64,gzip,hashlib,io,json,os,stat,tarfile
ROOT=Path("/tmp/heptakernel-8180-ready-caller-closure-k-01")
PUB=ROOT/"publication"
PREFIX="validation/ready-selector-eleven-source-8180"
BASE=PUB/PREFIX
def identity(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def read(path,limit=4<<20):
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  a=os.fstat(fd);assert stat.S_ISREG(a.st_mode) and a.st_size<=limit
  pieces=[];left=a.st_size+1
  while left:
   p=os.read(fd,min(left,65536))
   if not p:break
   pieces.append(p);left-=len(p)
  raw=b"".join(pieces);b=os.fstat(fd)
  assert len(raw)==a.st_size and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
  return raw,stat.S_IMODE(a.st_mode)
 finally:os.close(fd)
def save(path,raw):
 path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(raw)
 assert read(path)[0]==raw
 return identity(raw)
def wire(o):return (json.dumps(o,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode()
manifest_raw,_=read(ROOT/"generated-01/candidate-manifest.json")
assert identity(manifest_raw)=={"bytes":41538,"git_blob":"7110c634c7d34ce389e731fdea0461cea589a0fa","sha256":"f92d4311020da8f94e8e87279360278767e2064e5ec875f956cc3a5fe0ee9c91"}
manifest=json.loads(manifest_raw)
method_path=ROOT/"remap_x86_ready_caller_sources.py"
method,_=read(method_path)
assert identity(method)==manifest["method"]
tree=ast.parse(method.decode("ascii"))
pins=[n.value for n in tree.body if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="INPUTS"]
assert len(pins)==1
pins=ast.literal_eval(pins[0]);assert len(pins)==16
originals={}
for name,pin in pins.items():
 raw,mode=read(ROOT/"inputs"/name);assert identity(raw)==pin
 originals["inputs/"+name]=(ROOT/"inputs"/name,PREFIX+"/inputs/"+name,raw,mode)
assert sum(len(row[2]) for row in originals.values())==586663
assert len(manifest["modules"])==11 and manifest["total_source_bytes"]==557492

for row in manifest["modules"]:
 raw,mode=read(ROOT/"generated-01"/row["path"])
 assert identity(raw)=={k:row[k] for k in ("bytes","sha256","git_blob")}
 originals["generated/"+row["path"]]=(ROOT/"generated-01"/row["path"],row["path"],raw,mode)
for name,pub in [("source-relations.json",PREFIX+"/source-relations.json"),("candidate-manifest.json",PREFIX+"/candidate-manifest.json")]:
 raw,mode=read(ROOT/"generated-01"/name)
 if name=="source-relations.json":assert identity(raw)==manifest["source_relations"]
 originals["generated/"+name]=(ROOT/"generated-01"/name,pub,raw,mode)
_,mode=read(method_path)
originals["method/remap_x86_ready_caller_sources.py"]=(method_path,"tools/remap_x86_ready_caller_sources.py",method,mode)
for name in ("generation-execution.json","generation-tool-output.txt"):
 path=BASE/"original"/name;raw,mode=read(path)
 originals["original/"+name]=(path,PREFIX+"/original/"+name,raw,mode)
execution=json.loads(originals["original/generation-execution.json"][2])
terminal=execution["terminal"]
assert execution["attempts"]==1 and terminal["chunk_id"]=="fb3749" and terminal["exit_code"]==0
assert terminal["output"].encode()==originals["original/generation-tool-output.txt"][2]
summary=json.loads(terminal["output"])
assert summary["manifest"]==identity(manifest_raw) and summary["relations"]==manifest["source_relations"]
assert summary["modules"]==11 and summary["source_bytes"]==557492
assert summary["compiler_invocations"]==summary["native_or_guest_executions"]==0
assert len(originals)==32
inventory=[]
for member,(path,pub,raw,mode) in originals.items():
 dest=PUB/pub
 if dest!=path:save(dest,raw)
 assert read(dest)[0]==raw
 dest.chmod(0o600)
 inventory.append({"member":member,"publication_path":pub,"original_path":str(path),"original_mode":mode,"retained_mode":384,**identity(raw)})
inventory_raw=wire({"schema":"heptakernel.ready-source-generation-original-inventory.v1","files":inventory,"file_count":32,"total_bytes":sum(x["bytes"] for x in inventory)})
inventory_id=save(BASE/"original-file-inventory.json",inventory_raw)

buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode="w",format=tarfile.USTAR_FORMAT) as archive:
 for name in sorted(originals):
  raw=originals[name][2];info=tarfile.TarInfo(name)
  info.size=len(raw);info.mode=0o600;info.uid=info.gid=0;info.mtime=0
  info.uname=info.gname=""
  archive.addfile(info,io.BytesIO(raw))
tar_raw=buf.getvalue();compressed=io.BytesIO()
with gzip.GzipFile(fileobj=compressed,mode="wb",filename="",mtime=0,compresslevel=9) as f:f.write(tar_raw)
gz=compressed.getvalue();b64=base64.b64encode(gz)
encoded=b"\n".join(b64[i:i+76] for i in range(0,len(b64),76))+b"\n"
archive_id=save(BASE/"original-generation.tar.gz.base64",encoded)
saved,_=read(BASE/"original-generation.tar.gz.base64")
assert saved==encoded
assert base64.b64decode(b"".join(saved.splitlines()),validate=True)==gz
assert gzip.decompress(gz)==tar_raw
seen=[]
with tarfile.open(fileobj=io.BytesIO(tar_raw),mode="r:") as archive:
 for item in archive:
  assert item.name in originals and item.name not in seen
  assert item.isfile() and item.mode==0o600 and item.uid==item.gid==item.mtime==0
  assert not item.linkname and not item.pax_headers
  raw=originals[item.name][2]
  assert item.size==len(raw) and archive.extractfile(item).read(len(raw)+1)==raw
  seen.append(item.name)
assert seen==sorted(originals)
for path,pub,raw,mode in originals.values():
 assert read(path)[0]==raw and read(PUB/pub)[0]==raw
own,own_mode=read(Path(__file__).resolve())
own_id=save(BASE/"preserve-original-generation.py",own)
report={"schema":"heptakernel.ready-source-generation-preservation.v1",
 "status":"COMPLETE_ORIGINAL_DATA_SOURCE_GENERATION_PRESERVED",
 "original_terminal_chunk":"fb3749","original_exit_code":0,"original_attempts":1,
 "manifest":identity(manifest_raw),"generation_method":manifest["method"],
 "source_relations":manifest["source_relations"],"input_files":16,"input_bytes":586663,
 "candidate_modules":11,"candidate_source_bytes":557492,
 "preservation_method":own_id,"inventory":inventory_id,
 "archive":{"base64":archive_id,"gzip":identity(gz),"tar":identity(tar_raw),"members":32,
  "member_bytes":sum(x["bytes"] for x in inventory),"every_complete_member_equal":True,
  "full_saved_base64_gzip_tar_readback":True,"metadata_canonicalized":True,"extracted":False},
 "original_input_output_and_source_bytes_unchanged_after_read":True,
 "terminal_capture":"Complete original exec_command tool result and its output field. Separate stderr was not captured.",
 "saved_method_replays":0,"compiler_or_HIA_or_native_or_guest_executions":0,
 "scope":"Standard data preservation only. This reader does not renew runtime or compiler qualification."}
report_id=save(BASE/"preservation-report.json",wire(report))
print(json.dumps({"status":report["status"],"files":32,"original_bytes":report["archive"]["member_bytes"],
 "report":report_id,"inventory":inventory_id,"archive":archive_id,"gzip":identity(gz),
 "preservation_method":own_id,"saved_method_replays":0},sort_keys=True))
