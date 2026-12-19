#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""New bounded data archive of a completed observation; no subject execution."""
import base64,gzip,hashlib,io,json,os,stat,sys,tarfile,traceback
from pathlib import Path
S=Path("/tmp/heptakernel-8180-f10-full-caller-custody-r-01")
R=Path("/tmp/heptakernel-8180-f10-full-caller-proof-r-01")
M=S/"archive-once.py"; P=S/"custody-plan.json"; O=S/"custody"
PIN={"bytes":12120,"sha256":"e9b05302212df9b69725e4d7576d991ad3ccc04392de813ac7f2d610d866042c","git_blob":"dd12805c86030113e1848ab887c56cd02cc321a8"}
phase="ENTRY"
def ident(b):
 return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def snap(s):
 return {k:str(getattr(s,k)) for k in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns")}
def links(p):
 p=Path(p);assert p.is_absolute() and ".." not in p.parts
 q=Path("/")
 for i,x in enumerate(p.parts[1:]):
  q=q/x;a=os.lstat(q);assert not stat.S_ISLNK(a.st_mode)
  if i+1<len(p.parts[1:]):assert stat.S_ISDIR(a.st_mode)
 return p
def own(p):
 p=links(p);assert p in (M,P) or p.parent==S/"control"
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  assert stat.S_ISREG(os.fstat(fd).st_mode);os.fchmod(fd,0o600)
 finally:os.close(fd)
def rd(p,pin=None):
 p=links(p);fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
 with os.fdopen(fd,"rb") as f:
  a=os.fstat(f.fileno());assert stat.S_ISREG(a.st_mode) and stat.S_IMODE(a.st_mode)==0o600 and 0<=a.st_size<=16777216
  b=f.read(16777217);z=os.fstat(f.fileno())
 n=os.lstat(p);assert snap(a)==snap(z)==snap(n) and len(b)==a.st_size<=16777216
 got=ident(b)
 if pin is not None:assert all(got.get(k)==v for k,v in pin.items())
 return b,{"path":str(p),**got,"stat_before":snap(a),"stat_after":snap(z),"named_stat_after":snap(n),"mode":"0600","complete_read":True,"no_symlink_components":True}
def wr(p,b):
 links(Path(p).parent)
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
 again,r=rd(p,ident(b));assert again==b
 return r
def js(p,v):
 return wr(p,(json.dumps(v,indent=2,sort_keys=True,ensure_ascii=True)+"\n").encode("ascii"))
def strict(b):
 def pairs(rows):
  d={}
  for k,v in rows:assert k not in d;d[k]=v
  return d
 return json.loads(b.decode("ascii"),object_pairs_hook=pairs)
def run():
 global phase
 os.umask(0o077)
 assert sys.argv==[str(M)] and sys.implementation.name=="cpython" and sys.platform=="linux"
 assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize and __debug__
 links(S);assert stat.S_IMODE(os.lstat(S).st_mode)==0o700 and not os.path.lexists(O)
 os.mkdir(O,0o700);own(M);own(P)
 mb,mr=rd(M);pb,pr=rd(P,PIN);plan=strict(pb)
 assert plan["schema"]=="heptakernel.f10-full-caller-original-custody-plan.v1"
 assert plan["source_root"]==str(R) and plan["custody_stage"]==str(S) and plan["archive_output"]==str(O)
 rows=plan["members"];assert len(rows)==plan["expected_members"]==27
 assert sum(x["bytes"] for x in rows)==plan["expected_payload_bytes"]==5765500
 names=[x["archive_member"] for x in rows]
 assert len(set(names))==27 and len(set(x["source_path"] for x in rows))==27
 inputs=[];root_paths=[];phase="READ_ALL_27_ORIGINALS"
 for x in rows:
  n=x["archive_member"];assert type(n) is str and 0<len(n.encode("ascii"))<100 and not n.startswith("/") and ".." not in n.split("/") and "" not in n.split("/")
  p=Path(x["source_path"]);assert x["expected_mode"]=="0600"
  if n.startswith("control/"):assert p==S/n;own(p)
  else:assert p==R/n;root_paths.append(str(p))
  b,r=rd(p,{k:x[k] for k in ("bytes","sha256","git_blob")});inputs.append((x,b,r))
 actual=[]
 for d,subs,files in os.walk(R,followlinks=False):
  links(d)
  for n in subs:links(Path(d)/n)
  actual += [str(Path(d)/n) for n in files]
 assert sorted(actual)==sorted(root_paths) and len(actual)==24 and not os.path.lexists(R/"data-01/failure.json")
 phase="WRITE_DETERMINISTIC_TAR_GZIP";buf=io.BytesIO()
 with tarfile.open(fileobj=buf,mode="w",format=tarfile.USTAR_FORMAT) as t:
  for x,b,r in inputs:
   z=tarfile.TarInfo(x["archive_member"]);z.size=len(b);z.mode=0o600;z.uid=z.gid=z.mtime=0;z.uname=z.gname=""
   t.addfile(z,io.BytesIO(b))
 raw=buf.getvalue();assert len(raw)<=8454144
 compressed=gzip.compress(raw,compresslevel=9,mtime=0);assert len(compressed)<=8388608
 gr=wr(O/"original-data.tar.gz",compressed)
 phase="VERIFY_COMPLETE_GZIP_AND_TAR";decoded=gzip.decompress(compressed);assert decoded==raw
 reads=[];end=0
 with tarfile.open(fileobj=io.BytesIO(decoded),mode="r:") as t:
  members=t.getmembers();assert len(members)==27 and [x.name for x in members]==names
  for z,(x,b,r) in zip(members,inputs):
   assert z.isfile() and not z.issym() and not z.islnk() and z.mode==0o600 and z.uid==z.gid==z.mtime==0 and z.uname==z.gname=="" and z.size==x["bytes"] and not z.linkname and not z.pax_headers
   f=t.extractfile(z);assert f is not None
   restored=f.read(z.size+1);assert restored==b and ident(restored)=={k:x[k] for k in ("bytes","sha256","git_blob")}
   end=max(end,((z.offset_data+z.size+511)//512)*512)
   reads.append({"archive_member":z.name,**ident(restored),"mode":"0600","regular_file":True,"complete_payload_equal":True})
 assert len(decoded)-end>=1024 and decoded[end:]==b"\0"*(len(decoded)-end)
 phase="WRITE_AND_VERIFY_BASE64_PARTS";encoded=base64.b64encode(compressed);parts=[]
 for i,start in enumerate(range(0,len(encoded),65536),1):
  n="original-data.tar.gz.part-"+format(i,"04d")+".b64";b=encoded[start:start+65536]+b"\n";r=wr(O/n,b)
  parts.append({"name":n,**{k:r[k] for k in ("bytes","sha256","git_blob")},"mode":"0600"})
 assert 1<=len(parts)<=256
 joined=b""
 for x in parts:
  b,r=rd(O/x["name"],{k:x[k] for k in ("bytes","sha256","git_blob")});assert b.endswith(b"\n") and b.count(b"\n")==1
  joined += b[:-1]
 assert joined==encoded and base64.b64decode(joined,validate=True)==compressed
 phase="COMPLETE_ORIGINAL_POSTREADS";sources=[]
 for x,b,before in inputs:
  again,after=rd(x["source_path"],{k:x[k] for k in ("bytes","sha256","git_blob")});assert again==b and after==before
  sources.append({"role":x["role"],"archive_member":x["archive_member"],"source_before":before,"source_after":after,"complete_postread_equal":True,"original_mode":"0600","archive_mode":"0600"})
 for p,b,before in ((M,mb,mr),(P,pb,pr)):
  again,after=rd(p,ident(b));assert again==b and after==before
 again,after=rd(O/"original-data.tar.gz",ident(compressed));assert again==compressed and after==gr
 assert not os.path.lexists(R/"data-01/failure.json")
 report={"schema":"heptakernel.f10-full-caller-original-custody.v1","status":"ALL_27_ORIGINAL_MEMBERS_AND_COMPLETE_ARCHIVE_READBACK_PASS","original_observer_terminal":"13ec41","method":mr,"fixed_plan":pr,"source_scene_files":24,"archive_members":27,"payload_bytes":5765500,"gzip":ident(compressed),"gzip_Git_identity_is_content_identity_not_standalone_publication_claim":True,"uncompressed_tar":ident(raw),"parts":parts,"all_members_read_back":reads,"source_before_and_after":sources,"all_original_full_bytes_and_stats_unchanged":True,"all_archive_and_parts_full_readback_equal":True,"original_proof_failure_marker_absent":True,"old_archiver_author_proof_decoder_calls":0,"target_compiler_native_guest_calls":0,"refs_written":0,"requires_successful_external_terminal_complete_streams_and_no_archive_failure_marker":True}
 rr=js(O/"archive-manifest.json",report);assert not os.path.lexists(O/"archive-failure.json")
 print(json.dumps({"status":report["status"],"members":27,"payload_bytes":5765500,"gzip":ident(compressed),"parts":len(parts),"manifest":{k:rr[k] for k in ("path","bytes","sha256","git_blob")},"proof_calls":0,"target_calls":0},sort_keys=True))
 phase="COMPLETE"
if __name__=="__main__":
 try:run()
 except BaseException as e:
  if O.is_dir():
   try:js(O/"archive-failure.json",{"status":"ARCHIVE_FAILED_OR_INCOMPLETE","phase":phase,"error_type":type(e).__name__,"error":str(e),"traceback":traceback.format_exc(),"partial_originals_retained":True,"proof_calls":0,"target_calls":0})
   except BaseException as z:print("archive failure retention: "+str(z),file=sys.stderr)
  traceback.print_exc();raise SystemExit(1)
