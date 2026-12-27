#!/usr/bin/env python3
"""Ordinary static slow prime32 values, exact source excerpt and actual i386 C."""
import ctypes as C,hashlib,json,math,pathlib,random,re,struct,subprocess,sys,tempfile
P=pathlib.Path
prime,sqrt,root,src,cc,qemu=map(P,sys.argv[1:7]);cc=cc.resolve()
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
assert blob(prime.read_bytes())=="95a6f7960db9e6988e613553d6136a75d468e5d2"
assert blob(sqrt.read_bytes())=="a8170bb9142f396263a4164db4d83ba56665bdef"
assert sha(qemu.read_bytes())=="3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443"
assert sha(cc.read_bytes())=="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
M=2**32-1
# Independent small-prime sieve for ordinary numeric checks, not key generation.
sieve=[True]*65536;sieve[:2]=[False,False]
for p in range(2,256):
 if sieve[p]:sieve[p*p::p]=[False]*len(sieve[p*p::p])
ps=[i for i in range(2,65536) if sieve[i]]
def pred(x):
 if x==1:return True
 if x==0:return False
 for p in ps:
    if p*p>x:break
    if x%p==0:return False
 return True
def nxt(x):
 while x<M:
    x+=1
    if pred(x):break
 return x
a=prime.read_text();pbody=a[a.index("bool slow_is_prime_number(unsigned long x)"):a.index("static unsigned long clear_multiples(")]
b=sqrt.read_text();sbody=b[b.index("unsigned long int_sqrt(unsigned long x)"):b.index("\nEXPORT_SYMBOL(int_sqrt);")]
base="#include <stdint.h>\n#include <stdbool.h>\n#define ULONG_MAX UINT32_MAX\nstatic inline int __fls(unsigned long x){return 31-__builtin_clzl(x);}\n"+sbody+"\n"+pbody
rng=random.Random(7595)
rows=list(range(4096))+[rng.randrange(1<<18) for _ in range(2000)]+[M-i for i in range(32)]+[rng.getrandbits(32) for _ in range(64)]
exp=[(x,int(pred(x)),nxt(x)) for x in rows];digest=hashlib.sha256(b"".join(struct.pack("<3I",*r) for r in exp)).hexdigest()
with tempfile.TemporaryDirectory() as td:
 d=P(td)
 source=base+'''\n_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true i386");
struct row {unsigned long x,p,next;};
static const struct row rows[]={
'''+''.join("{"+",".join(str(v)+"UL" for v in r)+"},\n" for r in exp)+'''};
static int all(void){for(unsigned int i=0;i<sizeof(rows)/sizeof(rows[0]);++i){const struct row*p=&rows[i];if(slow_is_prime_number(p->x)!=p->p)return 1;if(slow_next_prime_number(p->x)!=p->next)return 2;}return 0;}
__attribute__((noreturn)) void _start(void){int r=all();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
 profiles=[]
 for name,flags in [("O0",["-O0"]),("O2",["-O2"]),("bad",["-O2"])]:
    c=d/(name+".c");c.write_text(source if name!="bad" else source.replace("!=p->next","!=p->next+1UL",1));exe=d/name
    rr=subprocess.run(["gcc","-m32","-ffreestanding","-fno-builtin","-fno-stack-protector","-fno-pie","-nostdlib","-static","-Wl,-e,_start",*flags,str(c),"-o",str(exe)],capture_output=True,text=True);assert rr.returncode==0,rr.stderr[-1500:]
    hdr=subprocess.check_output(["readelf","-Wh",str(exe)],text=True);assert "ELF32" in hdr and "Intel 80386" in hdr
    r=subprocess.run([str(qemu.resolve()),str(exe)],capture_output=True,timeout=60);assert r.returncode==(2 if name=="bad" else 0),r
    profiles.append({"name":name,"actual_elf_sha256":sha(exe.read_bytes()),"qemu_exit":r.returncode})
 paths=[root/"src/linux_int_sqrt_v1.hepta",root/"src/linux_slow_prime_scalar_v1.hepta",src]
 def compile(b,label):
    obj=d/(label+".o");obj.write_bytes(subprocess.check_output([str(cc)],input=b,env={"PATH":""}));return obj
 objs=[compile(p.read_bytes(),"n"+str(i)) for i,p in enumerate(paths)]
 rel=subprocess.check_output(["readelf","-Wr",str(objs[2])],text=True)
 assert sum("R_X86_64_PLT32" in l and "native_linux_slow_is_prime_number_v1" in l for l in rel.splitlines())==2
 def link(l,oo,ok=True):
    so=d/(l+".so");r=subprocess.run(["ld","-shared","-Bsymbolic","-z","noexecstack","--no-undefined","-o",str(so),*map(str,oo)],capture_output=True);assert (r.returncode==0)==ok
    if ok:return C.CDLL(str(so))
 link("missing_pred",[objs[0],objs[2]],False);link("missing_sqrt",objs[1:],False)
 def fun(l,n,ret):
    f=getattr(l,n);f.argtypes=[C.c_uint32];f.restype=ret;return f
 for lib in [link("forward",objs),link("reverse",objs[::-1])]:
    p=fun(lib,"native_linux_slow_is_prime_number32_v1",C.c_bool);q=fun(lib,"native_linux_slow_next_prime_number32_v1",C.c_uint32)
    for x,a,b in exp:assert (p(x),q(x))==(a,b)
 ss=src.read_text();mut=compile(ss.replace('"value":4294967295','"value":4294967294',1).encode(),"mut");bad=link("bad_hia",objs[:2]+[mut]);assert fun(bad,"native_linux_slow_next_prime_number32_v1",C.c_uint32)(M-1)==M-1
 print(json.dumps({"original_blob":{"prime_numbers.c":blob(prime.read_bytes()),"int_sqrt.c":blob(sqrt.read_bytes())},"source_blob":{p.name:blob(p.read_bytes()) for p in paths},"object_sha256":{p.name:sha(o.read_bytes()) for p,o in zip(paths,objs)},"actual_plt32":{"native_linux_slow_is_prime_number_v1":2},"rows":len(rows),"wide_near_boundary_rows":32,"actual_i386_profiles":profiles,"qemu_sha256":sha(qemu.read_bytes()),"same_corpus_hia_rows":len(rows),"independent_expected_table_sha256":digest,"missing_provider_rejections":2,"compiled_sentinel_mutant_detected":True,"scope":"only exact static slow prime helper source excerpt, no cached/public path, lock, RCU, allocation, bitmap, cryptographic key or worst-case latency claim; original 1 predicate true/next(0)=1 and ULONG_MAX32 sentinel; real i386 C and x86-64 HIA numerical values only"},indent=2,sort_keys=True))
