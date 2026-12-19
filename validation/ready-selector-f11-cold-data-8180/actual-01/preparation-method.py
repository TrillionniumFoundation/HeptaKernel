import hashlib,json,os,stat,sys
PINS=json.loads("[{\"path\":\"/tmp/heptakernel-8180-f11-cold-restorer-source-01/restore_f11_saved_data.py\",\"mode\":\"0600\",\"bytes\":25173,\"sha256\":\"6cea2b2f954be5c19083728e7d402a69f3d86f5f21b8ff19c54035282571897b\",\"git_blob\":\"4565b21a331ad273a82edf499794e98e4e558f5c\"},{\"path\":\"/tmp/heptakernel-8180-f11-cold-inputs-01/archive-manifest.json\",\"mode\":\"0600\",\"bytes\":7685,\"sha256\":\"d1cfb6266a1cb265b1cbb139a292fd836c957e941242c42cd90c7bfda48ca6b5\",\"git_blob\":\"c71df159aa1e5672c5f6bd7f7f1be0820fb2084a\"},{\"path\":\"/tmp/heptakernel-8180-f11-cold-inputs-01/original-data.tar.gz.part-0001.b64\",\"bytes\":65537,\"sha256\":\"9e0159efe408c19b8cce1a15c2c4f394604ebbe82b66767634108812eecd336f\",\"git_blob\":\"6513a9690ef339a222c0d20c5af2d3a9c4399754\",\"mode\":\"0600\"},{\"path\":\"/tmp/heptakernel-8180-f11-cold-inputs-01/original-data.tar.gz.part-0002.b64\",\"bytes\":65537,\"sha256\":\"eddf2a0f42c98f03d3b7d6b555f4d9936e73e0f6d4786749c928b6ca2cc851ce\",\"git_blob\":\"ba7ab8b7e1f458d988acc2e02ba7887111a728de\",\"mode\":\"0600\"},{\"path\":\"/tmp/heptakernel-8180-f11-cold-inputs-01/original-data.tar.gz.part-0003.b64\",\"bytes\":65537,\"sha256\":\"b2759f81caa2ab99fe6cd93c8b38f6594e6c7d947ff6039a0173c61948f9ba74\",\"git_blob\":\"e1e8f3172881dbf0e4c249a47b4c9ea17e8092c5\",\"mode\":\"0600\"},{\"path\":\"/tmp/heptakernel-8180-f11-cold-inputs-01/original-data.tar.gz.part-0004.b64\",\"bytes\":65537,\"sha256\":\"12b63c835c4b37382849879f834a537014ca34b1f169ce1fa0e22bbcdb2c5922\",\"git_blob\":\"f0efb911648659eed84c56afdb98d183e13d81b7\",\"mode\":\"0600\"},{\"path\":\"/tmp/heptakernel-8180-f11-cold-inputs-01/original-data.tar.gz.part-0005.b64\",\"bytes\":12421,\"sha256\":\"73365fa741457e60e79ad37143e76e94712575d3044a8b51509095bb9fa5f0ca\",\"git_blob\":\"8a6b7aebaeac74179a72538c747b4fc1a6a92567\",\"mode\":\"0600\"}]")
ROOT="/tmp/heptakernel-8180-f11-cold-restorer-source-01"
OUTPUT="/tmp/heptakernel-8180-f11-cold-data-01"
def ident(b):
 return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),git_blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest())
def stamp(s): return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
os.umask(0o077)
for p in (ROOT,"/tmp/heptakernel-8180-f11-cold-inputs-01"):
 s=os.lstat(p)
 if not stat.S_ISDIR(s.st_mode) or stat.S_IMODE(s.st_mode)!=0o700: raise ValueError("directory")
for p in (OUTPUT,ROOT+"/restore-01.stdout",ROOT+"/restore-01.stderr",ROOT+"/preparation-report.json"):
 if os.path.lexists(p): raise ValueError("fresh path "+p)
v=os.statvfs("/tmp")
if v.f_bavail*v.f_frsize<67108864: raise ValueError("free space")
rows=[]
for p in PINS:
 s=os.lstat(p["path"])
 if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1: raise ValueError("regular input")
 fd=os.open(p["path"],os.O_RDONLY|os.O_NOFOLLOW)
 try:
  t=os.fstat(fd)
  if (s.st_dev,s.st_ino)!=(t.st_dev,t.st_ino): raise ValueError("open")
  os.fchmod(fd,0o600);before=os.fstat(fd)
  with os.fdopen(fd,"rb",closefd=False) as f: b=f.read(p["bytes"]+1)
  after=os.fstat(fd)
 finally: os.close(fd)
 if stamp(before)!=stamp(after) or stamp(after)!=stamp(os.lstat(p["path"])): raise ValueError("unstable")
 i=ident(b)
 if i!={k:p[k] for k in ("bytes","sha256","git_blob")}: raise ValueError("identity")
 rows.append(dict(path=p["path"],**i,mode="0600",stat=stamp(after)))
if len(rows)!=7 or sum(x["bytes"] for x in rows)!=307427: raise ValueError("totals")
report=dict(schema="heptakernel.f11-new-cold-data-preparation.v1",status="ALL_SEVEN_FROZEN_INPUTS_READY",files=rows,input_files=7,input_bytes=307427,fresh_output_and_streams=True,directories_mode="0700",free_tmp_bytes=v.f_bavail*v.f_frsize,python=sys.executable,restorer_calls=0,archive_member_calls=0)
body=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
out=ROOT+"/preparation-report.json"
fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"wb") as f: f.write(body);f.flush();os.fsync(f.fileno())
with open(out,"rb") as f:
 if f.read()!=body: raise ValueError("readback")
print(json.dumps(dict(status=report["status"],files=7,bytes=307427,report=ident(body),restorer_calls=0),sort_keys=True))
