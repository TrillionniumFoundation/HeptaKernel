import hashlib,os,pathlib,stat
p=pathlib.Path("/tmp/heptakernel-8180-f10-callee-compose-l-03/data-01/composition-result.json")
def snap(s):return tuple(getattr(s,k) for k in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns"))
for q in (p,)+tuple(p.parents):assert not q.is_symlink()
a=p.lstat();assert stat.S_ISREG(a.st_mode) and a.st_nlink==1 and stat.S_IMODE(a.st_mode)==0o600 and a.st_size==691689
fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
try:
 assert snap(os.fstat(fd))==snap(a);parts=[];n=a.st_size
 while n:
  b=os.read(fd,min(n,1048576));assert b;parts.append(b);n-=len(b)
 assert not os.read(fd,1) and snap(os.fstat(fd))==snap(a)
finally:os.close(fd)
assert snap(p.lstat())==snap(a)
b=b"".join(parts)
assert hashlib.sha256(b).hexdigest()=="56a808d63a21a46e5b5a827b35d2034849ee36d1d291bea167a3e97565b38ee3"
assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()=="0163d582c8250b043c70cc1c7c9c393d8925147c"
b.decode("ascii");v=memoryview(b)
while v:
 n=os.write(1,v);assert n>0;v=v[n:]
