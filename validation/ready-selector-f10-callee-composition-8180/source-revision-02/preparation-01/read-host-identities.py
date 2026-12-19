# SPDX-License-Identifier: MIT
import hashlib,json,os,pathlib,stat,sys
def ident(b):
    return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),"git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()}
def snap(s):
    return {k:str(getattr(s,k)) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")}
rows=[]
for role,name in (("python","/opt/codex/runtimes/codex-primary-runtime/dependencies/python/bin/python3"),("bash","/bin/bash"),("env","/usr/bin/env"),("timeout","/usr/bin/timeout")):
    p=pathlib.Path(name).resolve(strict=True)
    a=p.lstat()
    assert stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=67108864
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        assert snap(os.fstat(fd))==snap(a)
        pieces=[];remaining=a.st_size
        while remaining:
            b=os.read(fd,min(1048576,remaining));assert b
            pieces.append(b);remaining-=len(b)
        assert not os.read(fd,1)
        raw=b"".join(pieces)
        assert snap(os.fstat(fd))==snap(a)
    finally:os.close(fd)
    assert snap(p.lstat())==snap(a)
    rows.append({"role":role,"path":str(p),"mode":stat.S_IMODE(a.st_mode),**ident(raw)})
method=pathlib.Path(__file__).read_bytes()
print(json.dumps({"schema":"heptakernel.f10-callee-host-whole-read.v1","status":"FOUR_FIXED_HOST_FILES_WHOLE_READ","method":ident(method),"host_files":rows,"runtime":{"executable":sys.executable,"version":sys.version,"implementation":sys.implementation.name,"isolated":sys.flags.isolated,"no_site":sys.flags.no_site,"dont_write_bytecode":sys.dont_write_bytecode},"observer_or_module_calls":0},sort_keys=True))

