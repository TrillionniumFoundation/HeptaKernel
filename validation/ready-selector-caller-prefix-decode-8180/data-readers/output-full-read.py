import hashlib,json,pathlib,stat
p=pathlib.Path("/tmp/heptakernel-8180-caller-prefix-decode-k-01/data-01/prefix-decoded-report.json")
before=p.stat()
assert stat.S_ISREG(before.st_mode) and before.st_size==2384272
raw=p.read_bytes()
after=p.stat()
assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
assert len(raw)==2384272 and hashlib.sha256(raw).hexdigest()=="7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378"
assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="9539d9afa5e2c395fa8d4f2f7863892bdcb3f520"
print(json.dumps({"text":raw.decode("utf-8")},ensure_ascii=True))
