import hashlib,json,os,stat,sys
s=json.loads(sys.argv[1]);fd=os.open(s["path"],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
try:
 a=os.fstat(fd);assert stat.S_ISREG(a.st_mode) and a.st_size==s["identity"]["bytes"]
 parts=[];total=0
 while total<a.st_size:
  p=os.read(fd,min(65536,a.st_size-total));assert p;parts.append(p);total+=len(p)
 assert os.read(fd,1)==b""
 b=os.fstat(fd)
 assert (a.st_dev,a.st_ino,a.st_mode,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_mode,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
 raw=b"".join(parts)
 got={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
 assert got==s["identity"]
 assert 0<=s["offset"]<len(raw) and s["length"]==200000
 text=raw[s["offset"]:s["offset"]+s["length"]].decode("ascii")
 print(json.dumps({"whole_identity":got,"offset":s["offset"],"raw":text},sort_keys=True))
finally:os.close(fd)
