import hashlib,json,pathlib,stat,sys
p=pathlib.Path("/tmp/heptakernel-8180-caller-prefix-flags-k-01/data-01/flags-report.json")
offset=int(sys.argv[1]); length=200000
assert 0<=offset<1501759
before=p.stat();raw=p.read_bytes();after=p.stat()
assert stat.S_ISREG(before.st_mode)
assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
assert raw.isascii() and len(raw)==1501759
assert hashlib.sha256(raw).hexdigest()=="a1d40408ef5f2a2dd11b708c5c999464ee3c68e84832fd872fcd990e43cdc8a6"
assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="82e3a0ca07dc4e7b2d60d7d01357763ab391f3d6"
part=raw[offset:offset+length]
print(json.dumps({"offset":offset,"bytes":len(part),"sha256":hashlib.sha256(part).hexdigest(),"text":part.decode("ascii")},sort_keys=True))
