import base64,hashlib,io,json,os,stat,sys,tarfile,termios,tty,zlib,resource
from pathlib import Path,PurePosixPath
R=Path("/tmp/heptakernel-qualification-recovered-8180-01")
def check(v,m):
 if not v: raise ValueError(m)
def ident(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
def verify(b,e):
 v=ident(b);check(all(v[k]==e[k] for k in v),"identity");return v
def save(p,b):
 p.parent.mkdir(parents=True,exist_ok=True)
 with p.open("xb") as f:f.write(b)
 p.chmod(0o600);check(p.read_bytes()==b,"readback")
resource.setrlimit(resource.RLIMIT_CPU,(60,60))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_FSIZE,(67108864,67108864))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
ref=json.loads((R/"reference.json").read_bytes());m=json.loads((R/"archive-members.json").read_bytes());t=json.loads((R/"transports.json").read_bytes())
check(len(ref["files"])==49 and len(t["parts"])==5 and m["member_count"]==77,"geometry")
check(not (R/"original49").exists(),"fresh root")
old={"root":ref["root"],"exists":Path(ref["root"]).exists(),"workspace_exists":Path("/workspace/scratch/8180d1087e74").exists()}
state=termios.tcgetattr(0)
tty.setraw(0)
try:
 print("READY_PARTS_5",flush=True)
 data=bytearray()
 for p in t["parts"]:
  check(p["offset"]==len(data),"offset")
  b=sys.stdin.buffer.read(p["bytes"]);verify(b,p)
  check(b.endswith(b"\n") and b"\n" not in b[:-1] and b"\r" not in b,"framing")
  d=base64.b64decode(b[:-1],validate=True);verify(d,p["decoded"]);check(base64.b64encode(d)+b"\n"==b,"inverse")
  save(R/"transport"/("%04d.b64"%p["index"]),b);data.extend(d);print(json.dumps({"saved_part":p["index"]}),flush=True)
 archive=bytes(data);verify(archive,t["archive"]);verify(archive,m["archive"])
 z=zlib.decompressobj(31);raw=z.decompress(archive,67108865)
 check(z.eof and not z.unconsumed_tail and not z.unused_data and len(raw)<=67108864,"gzip")
 verify(raw,m["tar"]);selected={};checked=[]
 with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as tf:
  entries=tf.getmembers();check(len(entries)==77 and len({x.name for x in entries})==77 and {x.name for x in entries}==set(m["members"]),"members")
  for e in entries:
   q=PurePosixPath(e.name);check(not q.is_absolute() and q.as_posix()==e.name and all(v not in ("",".","..") for v in q.parts) and "\\" not in e.name,"path")
   expected=m["members"][e.name];check(e.isfile() and e.size==expected["bytes"] and stat.S_IMODE(e.mode)==expected["mode"],"kind/size/mode")
   with tf.extractfile(e) as f:b=f.read(e.size+1)
   checked.append(dict(path=e.name,mode=stat.S_IMODE(e.mode),**verify(b,expected)))
   if e.name.startswith("restored/"):selected[e.name[9:]]=b
 check(set(selected)=={x["path"] for x in ref["files"]},"selected49")
 for row in ref["files"]:verify(selected[row["path"]],row);check(row["mode"]==384,"mode")
 for row in ref["files"]:save(R/"original49"/row["path"],selected[row["path"]])
 final=[]
 for row in ref["files"]:
  p=R/"original49"/row["path"];check(p.is_file() and not p.is_symlink() and stat.S_IMODE(p.stat().st_mode)==384,"final mode")
  final.append(dict(path=row["path"],mode=384,**verify(p.read_bytes(),row)))
 check(sum(x["bytes"] for x in final)==9995714,"sum")
 report=dict(schema="heptakernel.qualification-recovered-new-scene.v1",status="PASS",old_scene=old,new_root=str(R/"original49"),source_archive=ident(archive),source_tar=ident(raw),all77_original_members=checked,selected49=final,reference=ident((R/"reference.json").read_bytes()),method=ident(Path(__file__).read_bytes()),compiler_calls=0,GCC_calls=0,native_calls=0,guest_calls=0,historical_files_executed=0,scope="Exact historical bytes saved as new data copies; missing original scene is not relabelled or replayed.")
 save(R/"recovery-report.json",(json.dumps(report,sort_keys=True,indent=2)+"\n").encode())
 print(json.dumps(dict(status="PASS",files=49,bytes=9995714,report=ident((R/"recovery-report.json").read_bytes()))),flush=True)
except BaseException as e:
 save(R/"recovery-failure.json",(json.dumps(dict(status="FAILED",error=repr(e),old_scene=old,compiler_calls=0,native_calls=0))+"\n").encode());raise
finally:termios.tcsetattr(0,termios.TCSANOW,state)
