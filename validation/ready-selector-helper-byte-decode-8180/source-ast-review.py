import ast,hashlib,json,os,stat
p="/tmp/heptakernel-8180-helper-byte-decode-k-01/decode_ready_helper_x86_data.py"
fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
try:
 a=os.fstat(fd)
 assert stat.S_ISREG(a.st_mode) and a.st_size==40262
 raw=b""
 while len(raw)<a.st_size:
  q=os.read(fd,a.st_size-len(raw));assert q;raw+=q
 b=os.fstat(fd)
 assert (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
finally:os.close(fd)
ident={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}
assert ident=={"bytes":40262,"sha256":"9ad307d15c7ffe539bda6a2df765dc05da86ffbcd143a3c152b41a71525d423c","git_blob":"69b9caa12ccec206af3151a5be086e4911b900a8"}
tree=ast.parse(raw,p)
imports=[n.names[0].name for n in tree.body if isinstance(n,ast.Import)]
assert imports==["argparse","collections","hashlib","json","os","re","stat","struct","sys","traceback"]
print(json.dumps({"status":"SOURCE_IDENTITY_AND_AST_PASS","source":ident,"imports":imports,"definitions":[n.name for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))],"decoder_calls":0,"target_calls":0},sort_keys=True))
