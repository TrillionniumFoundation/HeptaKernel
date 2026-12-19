import hashlib,json,os,pathlib,stat
source=pathlib.Path("/tmp/heptakernel-8180-caller-prefix-decode-k-01/data-01/prefix-decoded-report.json")
root=pathlib.Path("/tmp/heptakernel-8180-caller-prefix-flags-k-01")
if not source.is_file():
 print(json.dumps({"status":"FIXED_INPUT_NEEDS_GIT_RESTORATION","mutations":0,"checker_invocations":0}))
else:
 before=source.stat(); raw=source.read_bytes(); after=source.stat()
 assert stat.S_ISREG(before.st_mode)
 assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
 assert len(raw)==2384272
 assert hashlib.sha256(raw).hexdigest()=="7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378"
 assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
 root.mkdir(mode=0o700); (root/"inputs").mkdir(mode=0o700)
 p=root/"inputs/decoded-report.json"
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:
  f.write(raw); f.flush(); os.fsync(f.fileno())
 assert p.read_bytes()==raw
 print(json.dumps({"status":"FIXED_SAVED_INPUT_COPIED_AND_WHOLE_READBACK_EQUAL","bytes":len(raw),"root":str(root),"checker_invocations":0},sort_keys=True))
