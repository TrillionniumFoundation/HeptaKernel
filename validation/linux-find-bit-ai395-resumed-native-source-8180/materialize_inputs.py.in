import ast,gzip,hashlib,io,json,os,pathlib,stat,sys,tarfile
def need(ok,message):
 if not ok: raise ValueError(message)
def ident(raw):
 return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
def match(raw,row):
 got=ident(raw)
 need(all(got[k]==row[k] for k in got),"whole input identity")
 return got
def read(path):
 s=path.lstat()
 need(stat.S_ISREG(s.st_mode) and not path.is_symlink() and s.st_nlink==1,"regular exclusive source")
 raw=path.read_bytes()
 t=path.lstat()
 need((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns),"stable complete source")
 return raw
need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize,"isolated Python")
need(os.geteuid()==1000,"original probe account")
os.umask(0o077)
raw_input=sys.stdin.buffer.read(1048577)
need(len(raw_input)<=1048576,"bounded input")
p=json.loads(raw_input)
root=pathlib.Path(p["root"])
need(str(root)=="/var/tmp/heptakernel-8180-findbit-resumed-01" and not root.exists(),"fresh exact destination")
archive=pathlib.Path(p["archive"]["path"])
archive_raw=read(archive)
need(len(archive_raw)==p["archive"]["size"] and hashlib.sha256(archive_raw).hexdigest()==p["archive"]["sha256"],"original archive")
tar_raw=gzip.decompress(archive_raw)
need(len(tar_raw)<=32*1024*1024,"bounded original tar")
pending=[]
with tarfile.open(fileobj=io.BytesIO(tar_raw),mode="r:") as tf:
 members=tf.getmembers()
 byname={m.name:m for m in members}
 need(len(members)==49 and len(byname)==49,"complete original archive members")
 for m in members:
  need(m.isfile() and not pathlib.PurePosixPath(m.name).is_absolute() and ".." not in pathlib.PurePosixPath(m.name).parts,"regular bounded archive member")
 for row in p["original_files"]:
  m=byname["ordinary/"+row["path"]]
  need(m.mode==row["mode"],"original mode")
  raw=tf.extractfile(m).read()
  match(raw,row)
  pending.append(("restored/ordinary/"+row["path"],raw,row["mode"]))
 q=p["qualification"];m=byname[q["path"]];raw=tf.extractfile(m).read();match(raw,q)
 need(m.mode==q["mode"],"qualification mode")
 pending.append(("restored/original-views-report.json",raw,q["mode"]))
need(len(p["original_files"])==43,"original43")
for row in p["files"]:
 relative=pathlib.PurePosixPath(row["path"])
 need(not relative.is_absolute() and ".." not in relative.parts,"safe payload path")
 raw=row["text"].encode();match(raw,row)
 if row["path"].endswith(".py"):ast.parse(raw)
 pending.append((row["path"],raw,row["mode"]))
need(len({name for name,_,_ in pending})==len(pending),"unique outputs")
need(sum(len(raw) for _,raw,_ in pending)<16*1024*1024,"materialization byte budget")
root.mkdir(mode=0o700)
rows=[]
for name,raw,mode in pending:
 path=root/name;path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
 with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 path.chmod(mode)
 need(read(path)==raw and stat.S_IMODE(path.stat().st_mode)==mode,"whole written file")
 rows.append({"path":name,**ident(raw),"mode":mode})
need(read(archive)==archive_raw,"unchanged uploaded original archive")
report={"schema":"heptakernel.find-bit-resumed-materialization.v1","status":"PASS_MATERIALIZATION_ONLY","root":str(root),"archive":ident(archive_raw),"payload":ident(raw_input),"files":rows,"original_toolchain_files":43,"candidate_compilations":0,"native_subject_entries":0}
report_raw=(json.dumps(report,sort_keys=True,indent=2)+"\n").encode()
with (root/"materialization.json").open("xb") as f:f.write(report_raw);f.flush();os.fsync(f.fileno())
print(json.dumps({"status":report["status"],"root":str(root),"files":len(rows),"report":ident(report_raw),"candidate_compilations":0,"native_subject_entries":0},sort_keys=True))
