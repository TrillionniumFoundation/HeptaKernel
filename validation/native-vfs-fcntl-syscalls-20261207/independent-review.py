#!/usr/bin/env python3
"""Independent native ABI review: manual bytes, no fcntl test oracle import."""
import ctypes as C
import hashlib,json,mmap,resource,struct
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
ROOT=Path('/workspace/scratch/b311cb19d327/HeptaKernel')
LIB=Path('/workspace/scratch/b311cb19d327/fcntl_work/host-v1/fcntl.so')
SOURCE=ROOT/'src/x86_vfs_fcntl_syscalls.hepta'
f=C.CDLL(str(LIB)).f0;f.argtypes=[C.c_void_p,C.c_size_t]*3;f.restype=C.c_uint32
U64=(1<<64)-1;high=0xfedcba9800000000;rows=[]
def put(b,at,n):struct.pack_into('<Q',b,at,n&U64)
def request(nr=72,fd=0,cmd=2,arg=0):
 q=bytearray(b'\x53'*128)
 for at,n in ((0,nr),(24,fd),(32,cmd),(40,arg)):put(q,at,n)
 return bytes(q)
def state():
 s=bytearray(b'\xa5'*8992)
 for i in range(8):
  for at,n in ((i*32,100+i),(i*32+8,i+1),(i*32+16,3),(i*32+24,0),(256+i*16,100+i),(264+i*16,i%2)):put(s,at,n)
 return bytes(s)
def call(label,q,s,want,expected=None,rc=0):
 reply=b'\xcc'*96
 buffers=[C.create_string_buffer(b'Q'*32+v+b'Z'*32)for v in (q,reply,s)]
 actual=f(*(x for b,v in zip(buffers,(q,reply,s))for x in (C.addressof(b)+32,len(v))))
 for b,v in zip(buffers,(q,reply,s)):assert b.raw[:32]==b'Q'*32 and b.raw[32+len(v):64+len(v)]==b'Z'*32
 assert buffers[0].raw[32:32+len(q)]==q and actual==rc,label
 out=buffers[1].raw[32:128];after=buffers[2].raw[32:32+len(s)]
 assert out==((want&U64).to_bytes(8,'little')+bytes(88)if not rc else reply),label
 assert after==(s if expected is None else expected),label
 rows.append(label)
for fd in range(8):
 for cmd in (2,high|2):
  for arg in (0,1,2,3,high,high|1,U64):
   before=state();expected=bytearray(before);put(expected,264+fd*16,arg&1)
   call('set-fd%d-cmd%x-arg%x'%(fd,cmd,arg),request(fd=high|fd,cmd=cmd,arg=arg),before,0,bytes(expected))
   call('get-fd%d-cmd%x-arg%x'%(fd,cmd,arg),request(fd=high|fd,cmd=high|1,arg=U64),bytes(expected),arg&1)
for fd in (8,0xffffffff):call('invalid-fd%d'%fd,request(fd=high|fd,arg=1),state(),-9)
for fd in range(8):
 for kind in ('empty','sidegen','sideflag','reserved'):
  before=bytearray(state())
  if kind=='empty':
   for at in (fd*32+8,fd*32+16):put(before,at,0)
  if kind=='sidegen':put(before,256+fd*16,999)
  if kind=='sideflag':put(before,264+fd*16,2)
  if kind=='reserved':put(before,fd*32+24,1)
  call('bad-%s-fd%d'%(kind,fd),request(fd=fd,arg=1),bytes(before),-9 if kind=='empty' else -5)
call('unknown-command',request(cmd=high|3),state(),-95)
call('full-number-unknown',request(nr=high|72),state(),0,rc=1)
for n in (0,383,8991,8993):call('wrong-state-size-%d'%n,request(),(state()+bytes(n))[:n],0,rc=1)
# Put the exact 384-byte descriptor/sidecar region at a page boundary.
# The whole declared 8992-byte suffix is PROT_NONE; success demonstrates no tail access.
libc=C.CDLL(None);libc.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int];libc.mprotect.restype=C.c_int
page=mmap.PAGESIZE;extent=5*page;mapping=mmap.mmap(-1,extent);base=C.addressof(C.c_char.from_buffer(mapping));ptr=base+page-384
before=state();C.memmove(ptr,before[:384],384)
assert libc.mprotect(base+page,4*page,0)==0
try:
 for fd in range(8):
  q=C.create_string_buffer(request(fd=high|fd,cmd=high|2,arg=high|1));r=C.create_string_buffer(b'\xcc'*96)
  assert f(C.addressof(q),128,C.addressof(r),96,ptr,8992)==0
  assert r.raw[:96]==bytes(96)
  expected=bytearray(before[:384])
  for written in range(fd+1):put(expected,264+written*16,1)
  assert C.string_at(ptr,384)==expected
  rows.append('protected-tail-fd%d'%fd)
finally:
 assert libc.mprotect(base,extent,mmap.PROT_READ|mmap.PROT_WRITE)==0;mapping.close()
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
report=dict(status='PASS',independent=True,oracle_imports=False,calls=len(rows),cases=rows,source_sha256=sha(SOURCE),shared_sha256=sha(LIB),script_sha256=sha(Path(__file__)),notes=['Manual 384-byte FD/sidecar fixture; opaque tail is deliberately outside this operation ownership.','Every accepted setter changes exactly its own eight-byte FD_CLOEXEC sidecar word.','Eight accepted setters complete with the declared state tail inaccessible.'])
(ROOT/'build/review-fcntl-native.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:report[k]for k in ('status','calls','source_sha256','shared_sha256')}))
