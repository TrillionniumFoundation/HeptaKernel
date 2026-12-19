#!/usr/bin/env python3
"""One new bounded preservation of frozen data. No member is executed."""
import argparse,base64,gzip,hashlib,io,json,os,resource,signal,stat,sys,tarfile,time,traceback
from pathlib import Path
ROOT=Path("/tmp/heptakernel-8180-f10-callee-family-bytes-l-01")
OUT=Path("/tmp/heptakernel-8180-f10-family-bytes-actual-l-01")
SELF=OUT/"preserve-originals.py"
PLAN=OUT/"preservation-plan.json"
KEYS=("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")
def need(ok,msg):
 if not ok:raise ValueError(msg)
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def stable(s):return {k:str(getattr(s,k)) for k in KEYS}
def ancestors(p):
 need(p.is_absolute(),"absolute path")
 for x in reversed(p.parents):
  s=x.lstat();need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode),"regular ancestor")
def read(p,pin,mode):
 ancestors(p);a=p.lstat()
 need(stat.S_ISREG(a.st_mode) and not stat.S_ISLNK(a.st_mode) and a.st_nlink==1,"regular single-link")
 need(stat.S_IMODE(a.st_mode)==int(mode,8) and a.st_size<=17825792,"mode/size")
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  need(stable(os.fstat(fd))==stable(a),"open stat");chunks=[];left=a.st_size
  while left:
   b=os.read(fd,min(left,1048576));need(bool(b),"short read");chunks.append(b);left-=len(b)
  need(os.read(fd,1)==b"","EOF");z=os.fstat(fd)
 finally:os.close(fd)
 end=p.lstat();need(stable(a)==stable(z)==stable(end),"stable read")
 raw=b"".join(chunks);i=ident(raw);need(all(i[k]==pin[k] for k in i),"whole identity")
 return raw,{"path":str(p),**i,"original_mode":mode,"stat":stable(end)}
def enc(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
def write(p,b):
 need(len(b)<=17825792,"bounded output");ancestors(p);need(not os.path.lexists(p),"fresh output")
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  pos=0
  while pos<len(b):
   n=os.write(fd,b[pos:]);need(n>0,"write progress");pos+=n
  os.fsync(fd)
 finally:os.close(fd)
 back,r=read(p,ident(b),"0600");need(back==b,"whole output readback");return r
def post(items,before):
 after={};same=len(items)==len(before)
 for x in items:
  try:
   _,r=read(ROOT/x["path"],x["identity"],x["mode"]);eq=r==before.get(x["path"]);after[x["path"]]={"same":eq,"whole":r};same=same and eq
  except Exception as e:after[x["path"]]={"same":False,"error":str(e)[:800]};same=False
 return after,same
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--self-sha256",required=True);ap.add_argument("--plan-sha256",required=True);args=ap.parse_args()
 os.umask(0o077);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 for k,v in ((resource.RLIMIT_CPU,45),(resource.RLIMIT_AS,536870912),(resource.RLIMIT_FSIZE,33554432),(resource.RLIMIT_NOFILE,64)):resource.setrlimit(k,(v,v))
 signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(60)
 start=time.monotonic_ns();before={};items=[];seeds={};seed_before={};failure=None;result=None
 try:
  need(Path(__file__).absolute()==SELF and Path.cwd()==Path("/"),"fixed invocation")
  for d in (ROOT,OUT):
   ancestors(d);s=d.lstat();need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and stat.S_IMODE(s.st_mode)==0o700,"private root")
  for n in ("archive-manifest.json","preservation-first-failure.json","original-object-byte-data.tar.gz"):need(not os.path.lexists(OUT/n),"fresh preservation")
  for role,p,sha in (("source",SELF,args.self_sha256),("plan",PLAN,args.plan_sha256)):
   b=p.read_bytes();pin=ident(b);need(pin["sha256"]==sha and len(b)<=262144,"fixed seed")
   seeds[role],seed_before[role]=read(p,pin,"0600")
  p=json.loads(seeds["plan"])
  need(p["schema"]=="heptakernel.f10-family-byte-actual-preservation-plan.v1" and p["root"]==str(ROOT) and p["output_root"]==str(OUT),"plan context")
  items=p["files"];need(len(items)==37 and len({x["path"] for x in items})==37,"37 originals")
  need(sum(x["identity"]["bytes"] for x in items)==p["total_file_bytes"]==13144201,"original total")
  need(all(x["path"] and not x["path"].startswith("/") and all(v not in ("",".","..") for v in x["path"].split("/")) for x in items),"allowlist paths")
  need(sorted(str(x.relative_to(ROOT)) for x in ROOT.rglob("*") if x.is_file())==sorted(x["path"] for x in items),"exact root inventory")
  payload={}
  for x in items:payload[x["path"]],before[x["path"]]=read(ROOT/x["path"],x["identity"],x["mode"])
  tarbuf=io.BytesIO()
  with tarfile.open(fileobj=tarbuf,mode="w",format=tarfile.USTAR_FORMAT) as tf:
   for x in items:
    b=payload[x["path"]];ti=tarfile.TarInfo(x["path"]);ti.size=len(b);ti.mode=0o600;ti.uid=ti.gid=0;ti.mtime=0;ti.uname=ti.gname="";tf.addfile(ti,io.BytesIO(b))
  tarraw=tarbuf.getvalue();need(len(tarraw)<=17825792,"tar bound");gb=io.BytesIO()
  with gzip.GzipFile(fileobj=gb,filename="",mode="wb",mtime=0,compresslevel=9) as gf:gf.write(tarraw)
  compressed=gb.getvalue();need(len(compressed)<=8388608,"gzip bound");need(gzip.decompress(compressed)==tarraw,"whole gzip roundtrip")
  seen=set();pos=0
  with tarfile.open(fileobj=io.BytesIO(tarraw),mode="r:") as tf:
   for ti in tf:
    need(ti.name in payload and ti.name not in seen and ti.isfile() and ti.type==tarfile.REGTYPE and ti.linkname=="" and not ti.pax_headers,"exact regular member")
    need(ti.mode==0o600 and ti.uid==ti.gid==0 and ti.mtime==0 and ti.uname==ti.gname=="","data archive metadata")
    need(ti.offset==pos and ti.offset_data==pos+512,"header coverage")
    f=tf.extractfile(ti);need(f is not None,"member bytes")
    with f:b=f.read(8388609)
    need(b==payload[ti.name],"whole member roundtrip")
    end=ti.offset_data+ti.size;pos=(end+511)&~511;need(not any(tarraw[end:pos]),"zero padding");seen.add(ti.name)
  need(seen==set(payload) and len(tarraw)-pos>=1024 and not any(tarraw[pos:]),"whole member set and EOF")
  ar=write(OUT/"original-object-byte-data.tar.gz",compressed);b64=base64.b64encode(compressed)
  need(base64.b64decode(b64,validate=True)==compressed,"Base64 roundtrip");parts=[]
  for i,startpart in enumerate(range(0,len(b64),65536),1):
   need(i<=172,"part count");name="original-object-byte-data.tar.gz.part-"+str(i).zfill(4)+".b64";b=b64[startpart:startpart+65536]+b"\n"
   write(OUT/name,b);parts.append({"path":name,**ident(b)})
  result={"schema":"heptakernel.f10-family-byte-actual-complete-preservation.v1","status":"ALL_ORIGINALS_ARCHIVED_AND_WHOLE_POSTREAD_EQUAL","method":ident(seeds["source"]),"plan":ident(seeds["plan"]),"original_file_count":37,"original_file_bytes":13144201,"archive":ident(compressed),"tar":ident(tarraw),"archive_receipt":ar,"parts":parts,"files":[{"path":x["path"],**x["identity"],"original_mode":x["mode"],"stored_mode":"0600"} for x in items],"whole_original_before":before,"seed_whole_before":seed_before,"archive_format":"USTAR_regular_0600","all_37_member_roundtrips":True,"old_method_or_target_or_member_calls":0,"producer_observation_repeated":False}
 except Exception as e:failure={"type":type(e).__name__,"message":str(e)[:1200],"traceback":traceback.format_exc()[-16384:]}
 after,same=post(items,before);seed_after={};seed_same=True
 for role,old in seed_before.items():
  try:
   p=SELF if role=="source" else PLAN;pin={k:old[k] for k in ("bytes","sha256","git_blob")};_,r=read(p,pin,"0600");eq=r==old;seed_after[role]={"same":eq,"whole":r};seed_same=seed_same and eq
  except Exception as e:seed_after[role]={"same":False,"error":str(e)[:800]};seed_same=False
 if failure is None and not(same and seed_same):failure={"type":"ValueError","message":"all original and seed postreads required","traceback":""}
 if failure is not None:
  try:write(OUT/"preservation-first-failure.json",enc({"schema":"heptakernel.f10-family-byte-preservation-failure.v1","first_failure":failure,"whole_original_before":before,"whole_original_after":after,"all_equal":same,"seed_whole_after":seed_after,"old_method_target_calls":0}))
  except Exception:pass
  sys.stderr.write(json.dumps(failure,sort_keys=True)+"\n");return 1
 result.update({"whole_original_after":after,"all_original_postreads_equal":True,"seed_whole_after":seed_after,"all_seed_postreads_equal":True,"elapsed_ns":time.monotonic_ns()-start})
 raw=enc(result);write(OUT/"archive-manifest.json",raw)
 sys.stdout.buffer.write(enc({"schema":"heptakernel.f10-family-byte-preservation-terminal.v1","status":result["status"],"manifest":ident(raw),"archive":result["archive"],"parts":len(parts),"files":37,"original_bytes":13144201,"all_afterreads_equal":True,"old_method_or_target_calls":0}));sys.stdout.buffer.flush();signal.alarm(0);return 0
if __name__=="__main__":raise SystemExit(main())
